import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import type {
  AppointmentRequest,
  AuthStatusPayload,
  BlogPost,
  BlogPostStatus,
  FaqItem,
  GalleryItem,
  ServiceItem,
} from './src/shared/types.ts';
import { cleanInstagramHandle, getPostStatus, isSafeHttpOrRelativeUrl, normalizePhoneDigits } from './src/shared/utils.ts';
import {
  cleanMultiline,
  cleanText,
  DEFAULT_SLOTS,
  deleteUploadedImageIfLocal,
  getPublicSitePayload,
  isValidStatus,
  readDb,
  readStoredAuth,
  saveStoredAuth,
  saveUploadedImage,
  slugifyTurkish,
  UPLOAD_DIR,
  ValidationError,
  verifyPasswordScrypt,
  writeDb,
} from './src/server/store.ts';

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const ROOT_DIR = process.cwd();

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

app.use(express.json({ limit: '10mb' }));

// ---- Session & Rate Limiting ----
interface SessionRecord {
  username: string;
  expiresAt: number;
}
const SESSIONS = new Map<string, SessionRecord>();
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;

interface RateLimitRecord {
  count: number;
  resetAt: number;
}
const LOGIN_ATTEMPTS = new Map<string, RateLimitRecord>();
const APPOINTMENT_LIMITS = new Map<string, RateLimitRecord>();

function pruneMap(map: Map<string, RateLimitRecord>, maxSize = 1000): void {
  const now = Date.now();
  if (map.size > maxSize) {
    for (const [k, v] of map.entries()) {
      if (v.resetAt <= now) map.delete(k);
    }
  }
}

function getClientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function getBearerToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return token || null;
}

function getAuthenticatedSession(req: Request): SessionRecord | null {
  const token = getBearerToken(req);
  if (!token) return null;
  const record = SESSIONS.get(token);
  if (!record) return null;
  if (record.expiresAt <= Date.now()) {
    SESSIONS.delete(token);
    return null;
  }
  return record;
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const session = getAuthenticatedSession(req);
  if (!session) {
    res.status(401).json({ error: 'Yönetici oturumu gerekli.' });
    return;
  }
  next();
}

function isEnvPasswordConfigured(): boolean {
  return Boolean(process.env.ADMIN_PASS && process.env.ADMIN_PASS.trim().length > 0);
}

function timingSafeCompareText(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

// ---- Auth Endpoints ----
app.get('/api/auth/status', (req, res) => {
  const session = getAuthenticatedSession(req);
  const envManaged = isEnvPasswordConfigured();
  const stored = readStoredAuth();
  const payload: AuthStatusPayload = {
    authenticated: Boolean(session),
    needsSetup: !envManaged && !stored,
    envManaged,
    username: session?.username,
  };
  res.json(payload);
});

app.post('/api/auth/setup', (req, res) => {
  if (isEnvPasswordConfigured()) {
    res.status(403).json({ error: 'Yönetici şifresi ortam değişkeni ile yönetiliyor.' });
    return;
  }
  if (readStoredAuth()) {
    res.status(409).json({ error: 'İlk kurulum zaten tamamlanmış. Lütfen giriş yapın.' });
    return;
  }
  const username = cleanText(req.body?.username, 40) || 'admin';
  const password = String(req.body?.password || '');
  if (!/^[a-zA-Z0-9._-]{3,40}$/.test(username)) {
    res.status(400).json({ error: 'Kullanıcı adı 3-40 karakter ve harf/rakam içermelidir.' });
    return;
  }
  if (password.length < 6 || password.length > 128) {
    res.status(400).json({ error: 'Şifre en az 6, en fazla 128 karakter olmalıdır.' });
    return;
  }
  const saved = saveStoredAuth(username, password);
  const token = crypto.randomBytes(32).toString('hex');
  SESSIONS.set(token, { username: saved.username, expiresAt: Date.now() + SESSION_TTL_MS });
  res.json({ ok: true, token, username: saved.username });
});

app.post('/api/auth/login', (req, res) => {
  const ip = getClientIp(req);
  const now = Date.now();
  pruneMap(LOGIN_ATTEMPTS);
  let limit = LOGIN_ATTEMPTS.get(ip);
  if (!limit || limit.resetAt <= now) {
    limit = { count: 0, resetAt: now + 10 * 60 * 1000 };
  }
  if (limit.count >= 5) {
    res.status(429).json({ error: 'Çok fazla başarısız deneme. 10 dakika sonra tekrar deneyin.' });
    return;
  }

  const usernameInput = String(req.body?.username || '').trim();
  const passwordInput = String(req.body?.password || '');

  let valid = false;
  let resolvedUsername = usernameInput;

  if (isEnvPasswordConfigured()) {
    const envUser = process.env.ADMIN_USER?.trim() || 'admin';
    const envPass = process.env.ADMIN_PASS!.trim();
    valid =
      timingSafeCompareText(usernameInput, envUser) &&
      timingSafeCompareText(passwordInput, envPass);
    resolvedUsername = envUser;
  } else {
    const stored = readStoredAuth();
    if (!stored) {
      res.status(400).json({ error: 'Henüz yönetici şifresi oluşturulmamış.' });
      return;
    }
    valid =
      timingSafeCompareText(usernameInput, stored.username) &&
      verifyPasswordScrypt(passwordInput, stored);
    resolvedUsername = stored.username;
  }

  if (!valid) {
    limit.count += 1;
    LOGIN_ATTEMPTS.set(ip, limit);
    res.status(401).json({ error: 'Kullanıcı adı veya şifre hatalı.' });
    return;
  }

  LOGIN_ATTEMPTS.delete(ip);
  const token = crypto.randomBytes(32).toString('hex');
  SESSIONS.set(token, { username: resolvedUsername, expiresAt: now + SESSION_TTL_MS });
  res.json({ ok: true, token, username: resolvedUsername });
});

app.post('/api/auth/logout', (req, res) => {
  const token = getBearerToken(req);
  if (token) SESSIONS.delete(token);
  res.json({ ok: true });
});

// ---- Public API ----
app.get('/api/public/site', (_req, res) => {
  res.setHeader('Cache-Control', 'no-cache');
  res.json(getPublicSitePayload());
});

app.post('/api/public/appointments', (req, res) => {
  const ip = getClientIp(req);
  const now = Date.now();
  pruneMap(APPOINTMENT_LIMITS);
  let limit = APPOINTMENT_LIMITS.get(ip);
  if (!limit || limit.resetAt <= now) {
    limit = { count: 0, resetAt: now + 15 * 60 * 1000 };
  }
  if (limit.count >= 5) {
    res.status(429).json({
      error: 'Kısa sürede çok fazla talep gönderdiniz. Acil durumlar için doğrudan arayabilirsiniz.',
    });
    return;
  }

  const name = cleanText(req.body?.name, 80);
  const phone = cleanText(req.body?.phone, 30);
  const service = cleanText(req.body?.service, 100);
  const preferredDate = cleanText(req.body?.preferredDate, 20);
  const preferredTime = cleanText(req.body?.preferredTime, 20);
  const note = cleanMultiline(req.body?.note, 400);

  if (name.length < 2) {
    res.status(400).json({ error: 'Lütfen adınızı ve soyadınızı girin.' });
    return;
  }
  const phoneDigits = phone.replace(/\D/g, '');
  if (phoneDigits.length < 10) {
    res.status(400).json({ error: 'Lütfen geçerli bir telefon numarası girin.' });
    return;
  }
  if (!service) {
    res.status(400).json({ error: 'Lütfen bir hizmet seçin.' });
    return;
  }

  limit.count += 1;
  APPOINTMENT_LIMITS.set(ip, limit);

  const db = readDb();
  const entry: AppointmentRequest = {
    id: `apt-${crypto.randomBytes(5).toString('hex')}`,
    name,
    phone,
    service,
    preferredDate,
    preferredTime,
    note,
    status: 'pending',
    createdAt: new Date().toISOString(),
  };
  db.appointments.unshift(entry);
  if (db.appointments.length > 500) {
    db.appointments = db.appointments.slice(0, 500);
  }
  writeDb(db);
  res.status(201).json({ ok: true, appointment: entry });
});

// ---- Admin API ----
app.get('/api/admin/overview', requireAdmin, (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.json(readDb());
});

app.put('/api/admin/settings', requireAdmin, (req, res) => {
  const db = readDb();
  const body = req.body || {};
  const mapsCandidate = cleanText(body.mapsUrl, 500);
  const safeMapsUrl = isSafeHttpOrRelativeUrl(mapsCandidate) ? mapsCandidate : db.settings.mapsUrl;

  const emailCandidate = cleanText(body.email, 120);
  const safeEmail = emailCandidate && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailCandidate) ? emailCandidate : '';

  const ogCandidate = cleanText(body.defaultOgImage, 300);
  const safeOgImage = ogCandidate && isSafeHttpOrRelativeUrl(ogCandidate) ? ogCandidate : db.settings.defaultOgImage;

  const themeCandidate = body.theme;
  const safeTheme =
    themeCandidate === 'obsidian' || themeCandidate === 'forest' || themeCandidate === 'ivory'
      ? themeCandidate
      : db.settings.theme || 'obsidian';

  db.settings = {
    ...db.settings,
    brandName: cleanText(body.brandName, 100) || db.settings.brandName,
    shortName: cleanText(body.shortName, 50) || db.settings.shortName,
    heroEyebrow: cleanText(body.heroEyebrow, 80) || db.settings.heroEyebrow,
    heroTitle: cleanText(body.heroTitle, 160) || db.settings.heroTitle,
    heroLead: cleanMultiline(body.heroLead, 500) || db.settings.heroLead,
    aboutEyebrow: cleanText(body.aboutEyebrow, 60) || db.settings.aboutEyebrow,
    aboutTitle: cleanText(body.aboutTitle, 140) || db.settings.aboutTitle,
    aboutParagraph1: cleanMultiline(body.aboutParagraph1, 1000) || db.settings.aboutParagraph1,
    aboutParagraph2: cleanMultiline(body.aboutParagraph2, 1000),
    phone: cleanText(body.phone, 30) || db.settings.phone,
    email: emailCandidate === '' ? '' : safeEmail || db.settings.email || '',
    whatsappText: cleanText(body.whatsappText, 300) || db.settings.whatsappText,
    instagram: cleanInstagramHandle(body.instagram) || db.settings.instagram,
    address: cleanMultiline(body.address, 300) || db.settings.address,
    mapsUrl: safeMapsUrl,
    hours: cleanMultiline(body.hours, 300) || db.settings.hours,
    seoTitle: cleanText(body.seoTitle, 100) || db.settings.seoTitle,
    seoDescription: cleanText(body.seoDescription, 220) || db.settings.seoDescription,
    defaultOgImage: safeOgImage,
    privacyNotice: cleanMultiline(body.privacyNotice, 400),
    ctaLabel: cleanText(body.ctaLabel, 40) || db.settings.ctaLabel || 'Randevu Al',
    theme: safeTheme,
  };
  writeDb(db);
  res.json({ ok: true, settings: db.settings });
});

app.post('/api/admin/settings/asset/:kind', requireAdmin, (req, res) => {
  const kind = req.params.kind;
  if (kind !== 'logo' && kind !== 'favicon' && kind !== 'defaultOgImage') {
    res.status(400).json({ error: 'Geçersiz marka görseli türü.' });
    return;
  }
  const db = readDb();
  const oldSrc = db.settings[kind];
  const saved = saveUploadedImage(req.body?.data, 'slots', req.body?.w, req.body?.h);
  db.settings[kind] = saved.src;
  writeDb(db);
  deleteUploadedImageIfLocal(oldSrc, 'slots');
  res.json({ settings: db.settings });
});

app.delete('/api/admin/settings/asset/:kind', requireAdmin, (req, res) => {
  const kind = req.params.kind;
  if (kind !== 'logo' && kind !== 'favicon' && kind !== 'defaultOgImage') {
    res.status(400).json({ error: 'Geçersiz marka görseli türü.' });
    return;
  }
  const db = readDb();
  const oldSrc = db.settings[kind];
  const defaults: Record<'logo' | 'favicon' | 'defaultOgImage', string> = {
    logo: '/assets/aistudio/logo_1fb864ef.webp',
    favicon: '/assets/aistudio/logo_1fb864ef.webp',
    defaultOgImage: '/assets/aistudio/salon-cephe_ae1ac7a9.webp',
  };
  db.settings[kind] = defaults[kind];
  writeDb(db);
  deleteUploadedImageIfLocal(oldSrc, 'slots');
  res.json({ settings: db.settings });
});

// Services CRUD
app.post('/api/admin/services', requireAdmin, (req, res) => {
  const name = cleanText(req.body?.name, 100);
  const description = cleanMultiline(req.body?.description, 500);
  if (!name || !description) {
    res.status(400).json({ error: 'Hizmet adı ve açıklaması zorunludur.' });
    return;
  }
  const db = readDb();
  const requestedSlug = cleanText(req.body?.slug, 70);
  const baseSlug = slugifyTurkish(requestedSlug || name);
  let slug = baseSlug;
  let counter = 2;
  while (db.services.some((s) => s.slug === slug)) {
    slug = `${baseSlug}-${counter++}`;
  }

  let image: string | undefined;
  if (req.body?.imageData) {
    const saved = saveUploadedImage(req.body.imageData, 'gallery', req.body?.w, req.body?.h);
    image = saved.src;
  } else if (req.body?.image && isSafeHttpOrRelativeUrl(req.body.image)) {
    image = String(req.body.image);
  }

  const item: ServiceItem = {
    id: `srv-${crypto.randomBytes(4).toString('hex')}`,
    slug,
    name,
    description,
    details: cleanMultiline(req.body?.details, 1500),
    priceNote: cleanText(req.body?.priceNote, 80),
    duration: cleanText(req.body?.duration, 40) || '',
    image,
    active: req.body?.active !== false,
  };
  db.services.push(item);
  writeDb(db);
  res.status(201).json({ services: db.services });
});

app.put('/api/admin/services/:id', requireAdmin, (req, res) => {
  const db = readDb();
  const idx = db.services.findIndex((s) => s.id === req.params.id);
  if (idx < 0) {
    res.status(404).json({ error: 'Hizmet bulunamadı.' });
    return;
  }
  const dir = req.body?.dir;
  if (dir === 'up' && idx > 0) {
    [db.services[idx - 1], db.services[idx]] = [db.services[idx], db.services[idx - 1]];
  } else if (dir === 'down' && idx < db.services.length - 1) {
    [db.services[idx + 1], db.services[idx]] = [db.services[idx], db.services[idx + 1]];
  } else if (typeof req.body?.toggleActiveOnly === 'boolean') {
    db.services[idx].active = req.body.toggleActiveOnly;
  } else {
    const name = cleanText(req.body?.name, 100);
    const description = cleanMultiline(req.body?.description, 500);
    if (!name || !description) {
      res.status(400).json({ error: 'Hizmet adı ve açıklaması zorunludur.' });
      return;
    }

    const requestedSlug = cleanText(req.body?.slug, 70);
    let nextSlug = db.services[idx].slug;
    if (requestedSlug) {
      const normalized = slugifyTurkish(requestedSlug);
      if (db.services.some((s, i) => i !== idx && s.slug === normalized)) {
        res.status(409).json({ error: 'Bu hizmet URL adresi (slug) başka bir hizmette kullanılıyor.' });
        return;
      }
      nextSlug = normalized;
    }

    let image = db.services[idx].image;
    if (req.body?.removeImage) {
      image = undefined;
    } else if (req.body?.imageData) {
      const saved = saveUploadedImage(req.body.imageData, 'gallery', req.body?.w, req.body?.h);
      image = saved.src;
    } else if (typeof req.body?.image === 'string') {
      image = req.body.image && isSafeHttpOrRelativeUrl(req.body.image) ? req.body.image : undefined;
    }

    db.services[idx] = {
      ...db.services[idx],
      slug: nextSlug,
      name,
      description,
      details: cleanMultiline(req.body?.details, 1500),
      priceNote: cleanText(req.body?.priceNote, 80),
      duration: cleanText(req.body?.duration, 40),
      image,
      active: req.body?.active !== false,
    };
  }
  writeDb(db);
  res.json({ services: db.services });
});

app.delete('/api/admin/services/:id', requireAdmin, (req, res) => {
  const db = readDb();
  const next = db.services.filter((s) => s.id !== req.params.id);
  if (next.length === db.services.length) {
    res.status(404).json({ error: 'Hizmet bulunamadı.' });
    return;
  }
  db.services = next;
  writeDb(db);
  res.json({ services: db.services });
});

// Gallery CRUD
app.post('/api/admin/gallery', requireAdmin, (req, res) => {
  const saved = saveUploadedImage(req.body?.data, 'gallery', req.body?.w, req.body?.h);
  const db = readDb();
  const item: GalleryItem = {
    id: `g-${crypto.randomBytes(5).toString('hex')}`,
    src: saved.src,
    w: saved.w,
    h: saved.h,
    alt: cleanText(req.body?.alt, 200) || 'Erçek Kuaför Salonu fotoğrafı',
    category: cleanText(req.body?.category, 40) || 'Salon',
    featured: Boolean(req.body?.featured),
    light: Boolean(req.body?.light),
  };
  db.gallery.push(item);
  writeDb(db);
  res.status(201).json({ gallery: db.gallery, item });
});

app.put('/api/admin/gallery/reorder', requireAdmin, (req, res) => {
  const ids = req.body?.ids;
  if (!Array.isArray(ids)) {
    res.status(400).json({ error: 'Geçersiz sıralama listesi.' });
    return;
  }
  const db = readDb();
  const map = new Map(db.gallery.map((g) => [g.id, g]));
  const reordered: GalleryItem[] = [];
  for (const id of ids) {
    const found = map.get(String(id));
    if (found) {
      reordered.push(found);
      map.delete(String(id));
    }
  }
  for (const leftover of map.values()) {
    reordered.push(leftover);
  }
  db.gallery = reordered;
  writeDb(db);
  res.json({ gallery: db.gallery });
});

app.put('/api/admin/gallery/:id', requireAdmin, (req, res) => {
  const db = readDb();
  const idx = db.gallery.findIndex((g) => g.id === req.params.id);
  if (idx < 0) {
    res.status(404).json({ error: 'Galeri öğesi bulunamadı.' });
    return;
  }

  const dir = req.body?.dir;
  if (dir === 'up' && idx > 0) {
    [db.gallery[idx - 1], db.gallery[idx]] = [db.gallery[idx], db.gallery[idx - 1]];
  } else if (dir === 'down' && idx < db.gallery.length - 1) {
    [db.gallery[idx + 1], db.gallery[idx]] = [db.gallery[idx], db.gallery[idx + 1]];
  } else {
    if (typeof req.body?.alt === 'string') {
      db.gallery[idx].alt = cleanText(req.body.alt, 200) || db.gallery[idx].alt;
    }
    if (typeof req.body?.category === 'string') {
      db.gallery[idx].category = cleanText(req.body.category, 40) || 'Salon';
    }
    if (typeof req.body?.featured === 'boolean') {
      db.gallery[idx].featured = req.body.featured;
    }
    if (typeof req.body?.light === 'boolean') {
      db.gallery[idx].light = req.body.light;
    }
    if (req.body?.data) {
      const oldSrc = db.gallery[idx].src;
      const saved = saveUploadedImage(req.body.data, 'gallery', req.body.w, req.body.h);
      db.gallery[idx].src = saved.src;
      db.gallery[idx].w = saved.w;
      db.gallery[idx].h = saved.h;
      delete db.gallery[idx].light;
      if (!db.gallery.some((x) => x.src === oldSrc)) {
        deleteUploadedImageIfLocal(oldSrc, 'gallery');
      }
    }
  }

  writeDb(db);
  res.json({ gallery: db.gallery });
});

app.delete('/api/admin/gallery/:id', requireAdmin, (req, res) => {
  const db = readDb();
  const idx = db.gallery.findIndex((g) => g.id === req.params.id);
  if (idx < 0) {
    res.status(404).json({ error: 'Galeri öğesi bulunamadı.' });
    return;
  }
  const [removed] = db.gallery.splice(idx, 1);
  writeDb(db);
  const usedInPosts = db.posts.some((p) => p.coverImage === removed.src);
  const usedInServices = db.services.some((s) => s.image === removed.src);
  if (!db.gallery.some((x) => x.src === removed.src) && !usedInPosts && !usedInServices) {
    deleteUploadedImageIfLocal(removed.src, 'gallery');
  }
  res.json({ gallery: db.gallery });
});

// Slot Images CRUD
app.put('/api/admin/slots/:slot', requireAdmin, (req, res) => {
  const slotKey = req.params.slot;
  if (slotKey !== 'hero' && slotKey !== 'about' && slotKey !== 'contact') {
    res.status(400).json({ error: 'Geçersiz görsel alanı.' });
    return;
  }
  const db = readDb();
  const oldSrc = db.slots[slotKey].src;
  const saved = saveUploadedImage(req.body?.data, 'slots', req.body?.w, req.body?.h);
  db.slots[slotKey] = {
    src: saved.src,
    w: saved.w,
    h: saved.h,
    alt: cleanText(req.body?.alt, 200) || db.slots[slotKey].alt,
    custom: true,
  };
  writeDb(db);
  deleteUploadedImageIfLocal(oldSrc, 'slots');
  res.json({ slots: db.slots });
});

app.delete('/api/admin/slots/:slot', requireAdmin, (req, res) => {
  const slotKey = req.params.slot;
  if (slotKey !== 'hero' && slotKey !== 'about' && slotKey !== 'contact') {
    res.status(400).json({ error: 'Geçersiz görsel alanı.' });
    return;
  }
  const db = readDb();
  const oldSrc = db.slots[slotKey].src;
  db.slots[slotKey] = structuredClone(DEFAULT_SLOTS[slotKey]);
  writeDb(db);
  deleteUploadedImageIfLocal(oldSrc, 'slots');
  res.json({ slots: db.slots });
});

// Blog Posts CRUD
function parseStatus(rawStatus: unknown, fallbackPublished: unknown): BlogPostStatus {
  if (rawStatus === 'published' || rawStatus === 'draft' || rawStatus === 'scheduled') {
    return rawStatus;
  }
  return fallbackPublished === false ? 'draft' : 'published';
}

app.post('/api/admin/posts', requireAdmin, (req, res) => {
  const title = cleanText(req.body?.title, 150);
  const desc = cleanText(req.body?.desc, 220);
  const body = cleanMultiline(req.body?.body, 25000);
  if (!title || !body) {
    res.status(400).json({ error: 'Yazı başlığı ve metni zorunludur.' });
    return;
  }
  const db = readDb();
  const rawSlug = cleanText(req.body?.slug, 70);
  const baseSlug = slugifyTurkish(rawSlug || title);
  if (rawSlug) {
    if (baseSlug === 'index' || db.posts.some((p) => p.slug === baseSlug)) {
      res.status(409).json({ error: 'Bu yazı URL adresi (slug) zaten kullanılıyor.' });
      return;
    }
  }
  let slug = baseSlug;
  let counter = 2;
  while (slug === 'index' || db.posts.some((p) => p.slug === slug)) {
    slug = `${baseSlug}-${counter++}`;
  }
  const date = /^\d{4}-\d{2}-\d{2}$/.test(String(req.body?.date || ''))
    ? String(req.body.date)
    : new Date().toISOString().slice(0, 10);

  let coverImage: string | undefined;
  if (req.body?.coverImageData) {
    const saved = saveUploadedImage(req.body.coverImageData, 'gallery', req.body?.w, req.body?.h);
    coverImage = saved.src;
  } else if (req.body?.coverImage && isSafeHttpOrRelativeUrl(req.body.coverImage)) {
    coverImage = String(req.body.coverImage);
  }

  const status = parseStatus(req.body?.status, req.body?.published);
  const post: BlogPost = {
    slug,
    title,
    desc: desc || title,
    date,
    category: cleanText(req.body?.category, 40) || 'Bakım Rehberi',
    body,
    status,
    published: status === 'published',
    coverImage,
    updatedAt: new Date().toISOString(),
  };
  db.posts.unshift(post);
  writeDb(db);
  res.status(201).json({ posts: db.posts, post });
});

app.put('/api/admin/posts/:slug', requireAdmin, (req, res) => {
  const db = readDb();
  const idx = db.posts.findIndex((p) => p.slug === req.params.slug);
  if (idx < 0) {
    res.status(404).json({ error: 'Yazı bulunamadı.' });
    return;
  }

  if (req.body?.restore === true) {
    delete db.posts[idx].deletedAt;
    db.posts[idx].status = 'draft';
    db.posts[idx].published = false;
    db.posts[idx].updatedAt = new Date().toISOString();
    writeDb(db);
    res.json({ posts: db.posts, post: db.posts[idx] });
    return;
  }

  const title = cleanText(req.body?.title, 150);
  const desc = cleanText(req.body?.desc, 220);
  const body = cleanMultiline(req.body?.body, 25000);
  if (!title || !body) {
    res.status(400).json({ error: 'Yazı başlığı ve metni zorunludur.' });
    return;
  }

  const requestedSlug = cleanText(req.body?.slug, 70);
  let nextSlug = db.posts[idx].slug;
  if (requestedSlug) {
    const normalized = slugifyTurkish(requestedSlug);
    if (normalized === 'index' || db.posts.some((p, i) => i !== idx && p.slug === normalized)) {
      res.status(409).json({ error: 'Bu URL adresi (slug) başka bir yazıda kullanılıyor.' });
      return;
    }
    nextSlug = normalized;
  }

  const date = /^\d{4}-\d{2}-\d{2}$/.test(String(req.body?.date || ''))
    ? String(req.body.date)
    : db.posts[idx].date;

  let coverImage = db.posts[idx].coverImage;
  if (req.body?.removeCoverImage) {
    coverImage = undefined;
  } else if (req.body?.coverImageData) {
    const saved = saveUploadedImage(req.body.coverImageData, 'gallery', req.body?.w, req.body?.h);
    coverImage = saved.src;
  } else if (typeof req.body?.coverImage === 'string' && isSafeHttpOrRelativeUrl(req.body.coverImage)) {
    coverImage = req.body.coverImage;
  }

  const status = parseStatus(req.body?.status, req.body?.published);
  db.posts[idx] = {
    ...db.posts[idx],
    slug: nextSlug,
    title,
    desc: desc || title,
    date,
    category: cleanText(req.body?.category, 40) || db.posts[idx].category || 'Bakım Rehberi',
    body,
    status,
    published: status === 'published' && !db.posts[idx].deletedAt,
    coverImage,
    updatedAt: new Date().toISOString(),
  };
  writeDb(db);
  res.json({ posts: db.posts, post: db.posts[idx] });
});

app.delete('/api/admin/posts/:slug', requireAdmin, (req, res) => {
  const db = readDb();
  const idx = db.posts.findIndex((p) => p.slug === req.params.slug);
  if (idx < 0) {
    res.status(404).json({ error: 'Yazı bulunamadı.' });
    return;
  }

  const permanent = req.query.permanent === '1' || Boolean(db.posts[idx].deletedAt);
  if (permanent) {
    const [removed] = db.posts.splice(idx, 1);
    writeDb(db);
    if (
      removed.coverImage &&
      !db.gallery.some((g) => g.src === removed.coverImage) &&
      !db.posts.some((p) => p.coverImage === removed.coverImage)
    ) {
      deleteUploadedImageIfLocal(removed.coverImage, 'gallery');
    }
  } else {
    db.posts[idx].deletedAt = new Date().toISOString();
    db.posts[idx].published = false;
    db.posts[idx].status = 'draft';
    db.posts[idx].updatedAt = new Date().toISOString();
    writeDb(db);
  }
  res.json({ posts: db.posts });
});

// FAQs CRUD
app.post('/api/admin/faqs', requireAdmin, (req, res) => {
  const question = cleanText(req.body?.question, 200);
  const answer = cleanMultiline(req.body?.answer, 1000);
  if (!question || !answer) {
    res.status(400).json({ error: 'Soru ve cevap alanları zorunludur.' });
    return;
  }
  const db = readDb();
  const item: FaqItem = {
    id: `faq-${crypto.randomBytes(4).toString('hex')}`,
    question,
    answer,
  };
  db.faqs.push(item);
  writeDb(db);
  res.status(201).json({ faqs: db.faqs });
});

app.put('/api/admin/faqs/:id', requireAdmin, (req, res) => {
  const db = readDb();
  const idx = db.faqs.findIndex((f) => f.id === req.params.id);
  if (idx < 0) {
    res.status(404).json({ error: 'Soru bulunamadı.' });
    return;
  }
  const dir = req.body?.dir;
  if (dir === 'up' && idx > 0) {
    [db.faqs[idx - 1], db.faqs[idx]] = [db.faqs[idx], db.faqs[idx - 1]];
  } else if (dir === 'down' && idx < db.faqs.length - 1) {
    [db.faqs[idx + 1], db.faqs[idx]] = [db.faqs[idx], db.faqs[idx + 1]];
  } else {
    const question = cleanText(req.body?.question, 200);
    const answer = cleanMultiline(req.body?.answer, 1000);
    if (!question || !answer) {
      res.status(400).json({ error: 'Soru ve cevap alanları zorunludur.' });
      return;
    }
    db.faqs[idx] = { ...db.faqs[idx], question, answer };
  }
  writeDb(db);
  res.json({ faqs: db.faqs });
});

app.delete('/api/admin/faqs/:id', requireAdmin, (req, res) => {
  const db = readDb();
  const next = db.faqs.filter((f) => f.id !== req.params.id);
  if (next.length === db.faqs.length) {
    res.status(404).json({ error: 'Soru bulunamadı.' });
    return;
  }
  db.faqs = next;
  writeDb(db);
  res.json({ faqs: db.faqs });
});

// Appointments CRUD
app.put('/api/admin/appointments/:id', requireAdmin, (req, res) => {
  const db = readDb();
  const idx = db.appointments.findIndex((a) => a.id === req.params.id);
  if (idx < 0) {
    res.status(404).json({ error: 'Randevu talebi bulunamadı.' });
    return;
  }
  if (!isValidStatus(req.body?.status)) {
    res.status(400).json({ error: 'Geçersiz randevu durumu.' });
    return;
  }
  db.appointments[idx].status = req.body.status;
  writeDb(db);
  res.json({ appointments: db.appointments });
});

app.delete('/api/admin/appointments/:id', requireAdmin, (req, res) => {
  const db = readDb();
  const next = db.appointments.filter((a) => a.id !== req.params.id);
  if (next.length === db.appointments.length) {
    res.status(404).json({ error: 'Randevu talebi bulunamadı.' });
    return;
  }
  db.appointments = next;
  writeDb(db);
  res.json({ appointments: db.appointments });
});

// ---- Safe Uploaded Image Serving ----
const UPLOAD_MIME: Record<string, string> = {
  '.webp': 'image/webp',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
};

app.get(/^\/uploads\/(gallery|slots)\/([a-zA-Z0-9._-]+)$/, (req, res) => {
  const match = /^\/uploads\/(gallery|slots)\/([a-zA-Z0-9._-]+)$/.exec(req.path);
  if (!match) {
    res.status(404).end();
    return;
  }
  const subDir = match[1];
  const fileName = path.basename(match[2]);
  const ext = path.extname(fileName).toLowerCase();
  const mime = UPLOAD_MIME[ext];
  if (!mime) {
    res.status(404).end();
    return;
  }
  const targetDir = path.join(UPLOAD_DIR, subDir);
  const resolved = path.resolve(targetDir, fileName);
  if (!resolved.startsWith(targetDir + path.sep) || !fs.existsSync(resolved)) {
    res.status(404).end();
    return;
  }
  res.setHeader('Content-Type', mime);
  res.setHeader('Cache-Control', 'public, max-age=604800');
  res.sendFile(resolved);
});

// ---- SEO Routes (robots.txt & sitemap.xml) ----
function getOrigin(req: Request): string {
  if (process.env.APP_URL && /^https?:\/\//i.test(process.env.APP_URL)) {
    return process.env.APP_URL.replace(/\/+$/, '');
  }
  const host = req.get('host') || `localhost:${PORT}`;
  const proto = req.protocol || 'http';
  return `${proto}://${host}`;
}

app.get('/robots.txt', (req, res) => {
  const origin = getOrigin(req);
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(
    `User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/\n\nSitemap: ${origin}/sitemap.xml\n`
  );
});

app.get('/sitemap.xml', (req, res) => {
  const origin = getOrigin(req);
  const db = readDb();
  const today = new Date().toISOString().slice(0, 10);
  const publishedPosts = db.posts.filter((p) => !p.deletedAt && getPostStatus(p) === 'published');
  const activeServices = db.services.filter((s) => s.active !== false);

  const urls = [
    { loc: `${origin}/`, lastmod: today, priority: '1.0' },
    { loc: `${origin}/hakkimizda`, lastmod: today, priority: '0.8' },
    { loc: `${origin}/hizmetler`, lastmod: today, priority: '0.9' },
    ...activeServices.map((s) => ({
      loc: `${origin}/hizmetler/${encodeURIComponent(s.slug)}`,
      lastmod: today,
      priority: '0.8',
    })),
    { loc: `${origin}/galeri`, lastmod: today, priority: '0.8' },
    { loc: `${origin}/blog`, lastmod: today, priority: '0.8' },
    ...publishedPosts.map((p) => ({
      loc: `${origin}/blog/${encodeURIComponent(p.slug)}`,
      lastmod: p.date,
      priority: '0.7',
    })),
    { loc: `${origin}/iletisim`, lastmod: today, priority: '0.9' },
  ];

  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls
    .map(
      (u) =>
        `  <url>\n    <loc>${u.loc}</loc>\n    <lastmod>${u.lastmod}</lastmod>\n    <priority>${u.priority}</priority>\n  </url>`
    )
    .join('\n')}\n</urlset>\n`;
  res.setHeader('Content-Type', 'application/xml; charset=utf-8');
  res.send(xml);
});

// ---- Legacy static & auth URL redirects ----
app.get('/blog/index.html', (_req, res) => res.redirect(301, '/blog'));
app.get(/^\/blog\/([a-z0-9-]+)\.html$/, (req, res) => {
  const slug = req.path.replace(/^\/blog\//, '').replace(/\.html$/, '');
  res.redirect(301, `/blog/${slug}`);
});
app.get('/admin/login', (_req, res) => res.redirect(301, '/admin'));
app.get('/admin/login.html', (_req, res) => res.redirect(301, '/admin'));
app.get('/admin/index.html', (_req, res) => res.redirect(301, '/admin'));

// ---- Error handler for API ----
app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
  if (!req.path.startsWith('/api/')) {
    next(err);
    return;
  }
  if (err instanceof ValidationError) {
    res.status(err.statusCode).json({ error: err.message });
    return;
  }
  console.error('API Error:', err);
  res.status(500).json({ error: 'Sunucu hatası oluştu. Lütfen tekrar deneyin.' });
});

// ---- Dynamic SEO Head Injection ----
function escapeHtmlAttr(str: string): string {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function toAbsImage(origin: string, src?: string): string {
  const target = src || '/assets/aistudio/salon-cephe_ae1ac7a9.webp';
  return target.startsWith('http') ? target : `${origin}${target}`;
}

function buildDynamicSeoHtml(
  templateHtml: string,
  req: Request
): { html: string; statusCode: number } {
  const origin = getOrigin(req);
  const db = readDb();
  const s = db.settings;
  const pathname = req.path === '/' ? '/' : req.path.replace(/\/+$/, '') || '/';

  let statusCode = 200;
  let title = s.seoTitle || `${s.brandName} | Körfez, Kocaeli`;
  let description = s.seoDescription;
  let ogType = 'website';
  let canonical = `${origin}${pathname}`;
  let extraHead = '';
  let ogImage = toAbsImage(origin, s.defaultOgImage || s.logo);
  const faviconHref = s.favicon || '/assets/aistudio/logo_1fb864ef.webp';

  const phoneInternational = `+${normalizePhoneDigits(s.phone)}`;
  const barberLd = {
    '@context': 'https://schema.org',
    '@type': 'BarberShop',
    name: s.brandName,
    url: origin,
    image: toAbsImage(origin, s.defaultOgImage),
    telephone: phoneInternational,
    ...(s.email ? { email: s.email } : {}),
    address: {
      '@type': 'PostalAddress',
      streetAddress: s.address.split('\n')[0] || 'Güney Mahallesi, Tuğrul Caddesi, No:54/B',
      addressLocality: 'Körfez',
      addressRegion: 'Kocaeli',
      addressCountry: 'TR',
    },
    sameAs: [`https://www.instagram.com/${cleanInstagramHandle(s.instagram)}/`],
  };

  const makeBreadcrumbLd = (items: Array<{ name: string; path: string }>) => ({
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: items.map((it, idx) => ({
      '@type': 'ListItem',
      position: idx + 1,
      name: it.name,
      item: `${origin}${it.path}`,
    })),
  });

  if (pathname === '/admin' || pathname.startsWith('/admin/')) {
    title = `Yönetim Paneli | ${s.brandName}`;
    description = `${s.brandName} yönetim paneli girişi.`;
    extraHead = '<meta name="robots" content="noindex,nofollow" />';
  } else if (pathname === '/') {
    const faqLd =
      db.faqs.length > 0
        ? {
            '@context': 'https://schema.org',
            '@type': 'FAQPage',
            mainEntity: db.faqs.map((f) => ({
              '@type': 'Question',
              name: f.question,
              acceptedAnswer: { '@type': 'Answer', text: f.answer },
            })),
          }
        : null;
    extraHead = `<script type="application/ld+json">${JSON.stringify(barberLd).replace(/</g, '\\u003c')}</script>${
      faqLd ? `<script type="application/ld+json">${JSON.stringify(faqLd).replace(/</g, '\\u003c')}</script>` : ''
    }`;
  } else if (pathname === '/hakkimizda') {
    title = `Hakkımızda | ${s.brandName}`;
    description = `${s.brandName} hakkında bilgiler, salon yaklaşımımız ve Körfez / Kocaeli'deki adresimiz.`;
    ogImage = toAbsImage(origin, db.slots.about.src);
    extraHead = `<script type="application/ld+json">${JSON.stringify(
      makeBreadcrumbLd([
        { name: 'Ana Sayfa', path: '/' },
        { name: 'Hakkımızda', path: '/hakkimizda' },
      ])
    ).replace(/</g, '\\u003c')}</script>`;
  } else if (pathname === '/hizmetler') {
    title = `Hizmetlerimiz | ${s.brandName}`;
    description = `Körfez’de erkek saç kesimi, sakal tıraşı ve düzenleme, şekillendirme ve kişisel bakım hizmetlerimiz.`;
    ogImage = toAbsImage(origin, db.slots.hero.src);
    extraHead = `<script type="application/ld+json">${JSON.stringify(
      makeBreadcrumbLd([
        { name: 'Ana Sayfa', path: '/' },
        { name: 'Hizmetler', path: '/hizmetler' },
      ])
    ).replace(/</g, '\\u003c')}</script>`;
  } else if (pathname.startsWith('/hizmetler/')) {
    const slug = decodeURIComponent(pathname.slice('/hizmetler/'.length));
    const srv = db.services.find((x) => x.slug === slug && x.active !== false);
    if (srv) {
      title = `${srv.name} | ${s.brandName}`;
      description = srv.description;
      if (srv.image) ogImage = toAbsImage(origin, srv.image);
      const serviceLd = {
        '@context': 'https://schema.org',
        '@type': 'Service',
        name: srv.name,
        description: srv.description,
        provider: { '@type': 'BarberShop', name: s.brandName },
        areaServed: 'Körfez, Kocaeli',
      };
      extraHead = `<script type="application/ld+json">${JSON.stringify(serviceLd).replace(/</g, '\\u003c')}</script><script type="application/ld+json">${JSON.stringify(
        makeBreadcrumbLd([
          { name: 'Ana Sayfa', path: '/' },
          { name: 'Hizmetler', path: '/hizmetler' },
          { name: srv.name, path: `/hizmetler/${srv.slug}` },
        ])
      ).replace(/</g, '\\u003c')}</script>`;
    } else {
      statusCode = 404;
      title = `Hizmet Bulunamadı | ${s.brandName}`;
      extraHead = '<meta name="robots" content="noindex,nofollow" />';
    }
  } else if (pathname === '/galeri') {
    title = `Galeri | ${s.brandName}`;
    description = `${s.brandName} salonumuzdan fotoğraflar, kesim örnekleri ve videolar.`;
    ogImage = toAbsImage(origin, db.gallery[0]?.src || s.defaultOgImage);
    extraHead = `<script type="application/ld+json">${JSON.stringify(
      makeBreadcrumbLd([
        { name: 'Ana Sayfa', path: '/' },
        { name: 'Galeri', path: '/galeri' },
      ])
    ).replace(/</g, '\\u003c')}</script>`;
  } else if (pathname === '/blog') {
    title = `Blog: Saç ve Sakal Bakımı Rehberi | ${s.brandName}`;
    description =
      'Körfez’deki Erçek Kuaför Salonu’ndan erkek saç kesimi, sakal bakımı ve şekillendirme üzerine pratik yazılar.';
    extraHead = `<script type="application/ld+json">${JSON.stringify(
      makeBreadcrumbLd([
        { name: 'Ana Sayfa', path: '/' },
        { name: 'Blog', path: '/blog' },
      ])
    ).replace(/</g, '\\u003c')}</script>`;
  } else if (pathname.startsWith('/blog/')) {
    const slug = decodeURIComponent(pathname.slice('/blog/'.length));
    const post = db.posts.find((p) => p.slug === slug && !p.deletedAt && getPostStatus(p) === 'published');
    if (post) {
      title = `${post.title} | ${s.brandName}`;
      description = post.desc;
      ogType = 'article';
      if (post.coverImage) {
        ogImage = toAbsImage(origin, post.coverImage);
      }
      const blogLd = {
        '@context': 'https://schema.org',
        '@type': 'BlogPosting',
        headline: post.title,
        description: post.desc,
        datePublished: post.date,
        dateModified: post.updatedAt || post.date,
        inLanguage: 'tr',
        mainEntityOfPage: canonical,
        author: { '@type': 'Organization', name: s.brandName },
        publisher: { '@type': 'Organization', name: s.brandName },
      };
      extraHead = `<script type="application/ld+json">${JSON.stringify(blogLd).replace(/</g, '\\u003c')}</script><script type="application/ld+json">${JSON.stringify(
        makeBreadcrumbLd([
          { name: 'Ana Sayfa', path: '/' },
          { name: 'Blog', path: '/blog' },
          { name: post.title, path: `/blog/${post.slug}` },
        ])
      ).replace(/</g, '\\u003c')}</script>`;
    } else {
      statusCode = 404;
      title = `Yazı Bulunamadı | ${s.brandName}`;
      extraHead = '<meta name="robots" content="noindex,nofollow" />';
    }
  } else if (pathname === '/iletisim') {
    title = `İletişim & Randevu | ${s.brandName}`;
    description = `${s.brandName} adres, telefon, çalışma saatleri ve hızlı randevu talebi formu. Körfez / Kocaeli: ${s.phone}.`;
    ogImage = toAbsImage(origin, db.slots.contact.src);
    extraHead = `<script type="application/ld+json">${JSON.stringify(barberLd).replace(/</g, '\\u003c')}</script><script type="application/ld+json">${JSON.stringify(
      makeBreadcrumbLd([
        { name: 'Ana Sayfa', path: '/' },
        { name: 'İletişim', path: '/iletisim' },
      ])
    ).replace(/</g, '\\u003c')}</script>`;
  } else {
    statusCode = 404;
    title = `Sayfa Bulunamadı (404) | ${s.brandName}`;
    description = 'Aradığınız sayfa bulunamadı.';
    extraHead = '<meta name="robots" content="noindex,nofollow" />';
  }

  const canonicalLine =
    statusCode === 404
      ? ''
      : `\n    <link rel="canonical" href="${escapeHtmlAttr(canonical)}" />\n    <meta property="og:url" content="${escapeHtmlAttr(canonical)}" />`;

  const seoTags = `${extraHead}${canonicalLine}
    <meta property="og:image" content="${escapeHtmlAttr(ogImage)}" />`;

  const html = templateHtml
    .replace(/<title>[\s\S]*?<\/title>/, `<title>${escapeHtmlAttr(title)}</title>`)
    .replace(
      /<link\s+rel="icon"\s+href="[^"]*"\s+type="[^"]*"\s*\/?>/i,
      `<link rel="icon" href="${escapeHtmlAttr(faviconHref)}" />`
    )
    .replace(
      /<meta\s+name="description"\s+content="[^"]*"\s*\/?>/i,
      `<meta name="description" content="${escapeHtmlAttr(description)}" />`
    )
    .replace(
      /<meta\s+property="og:type"\s+content="[^"]*"\s*\/?>/i,
      `<meta property="og:type" content="${ogType}" />`
    )
    .replace(
      /<meta\s+property="og:title"\s+content="[^"]*"\s*\/?>/i,
      `<meta property="og:title" content="${escapeHtmlAttr(title)}" />`
    )
    .replace(
      /<meta\s+property="og:description"\s+content="[^"]*"\s*\/?>/i,
      `<meta property="og:description" content="${escapeHtmlAttr(description)}" />`
    )
    .replace(
      /<meta\s+name="twitter:title"\s+content="[^"]*"\s*\/?>/i,
      `<meta name="twitter:title" content="${escapeHtmlAttr(title)}" />`
    )
    .replace(
      /<meta\s+name="twitter:description"\s+content="[^"]*"\s*\/?>/i,
      `<meta name="twitter:description" content="${escapeHtmlAttr(description)}" />`
    )
    .replace('<!--SEO_HEAD-->', seoTags);

  return { html, statusCode };
}

function isStaticOrAssetRequest(reqPath: string): boolean {
  if (
    reqPath.startsWith('/api/') ||
    reqPath.startsWith('/uploads/') ||
    reqPath.startsWith('/assets/') ||
    reqPath.startsWith('/src/') ||
    reqPath.startsWith('/@') ||
    reqPath.startsWith('/node_modules/')
  ) {
    return true;
  }
  return /\.[a-zA-Z0-9]{2,5}$/.test(reqPath);
}

// ---- Vite Dev / Static Prod Server Bootstrap ----
async function startServer() {
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'custom',
    });
    app.use(vite.middlewares);

    app.use(async (req, res, next) => {
      if (req.method !== 'GET' || isStaticOrAssetRequest(req.path)) {
        next();
        return;
      }
      try {
        const rawHtml = fs.readFileSync(path.join(ROOT_DIR, 'index.html'), 'utf8');
        const transformed = await vite.transformIndexHtml(req.originalUrl, rawHtml);
        const { html, statusCode } = buildDynamicSeoHtml(transformed, req);
        res.status(statusCode).set({ 'Content-Type': 'text/html; charset=utf-8' }).end(html);
      } catch (err) {
        vite.ssrFixStacktrace(err as Error);
        next(err);
      }
    });
  } else {
    const distDir = path.join(ROOT_DIR, 'dist');
    app.use(express.static(distDir, { index: false, maxAge: '7d' }));

    app.use((req, res, next) => {
      if (req.method !== 'GET' || isStaticOrAssetRequest(req.path)) {
        next();
        return;
      }
      const distIndex = path.join(distDir, 'index.html');
      if (!fs.existsSync(distIndex)) {
        res.status(500).send('Uygulama derlenmemiş (dist/index.html bulunamadı).');
        return;
      }
      const rawHtml = fs.readFileSync(distIndex, 'utf8');
      const { html, statusCode } = buildDynamicSeoHtml(rawHtml, req);
      res.status(statusCode).set({ 'Content-Type': 'text/html; charset=utf-8' }).end(html);
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Erçek Kuaför Salonu sunucusu çalışıyor: http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Sunucu başlatılamadı:', err);
  process.exit(1);
});
