'use strict';

const crypto = require('crypto');
const mongoose = require('mongoose');

const CODE_PREFIX = 'FERUMI-DROP001-';
const MAX_LINKS_PER_SUBMIT = 25;
const MAX_LINKS_PER_ENTRY = 80;
const FORM_MIN_AGE_MS = 2500;
const FORM_MAX_AGE_MS = 6 * 60 * 60 * 1000;
const CLAIM_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

const PRIZES = [
    {
        slot: 1,
        kicker: 'Premio 1',
        title: 'Video más viral',
        award: 'Una caja completa del DROP 01, igual a la que compró la ganadora.',
        rule: 'Gana el video con mayor cantidad de visualizaciones reales, según las bases del concurso.'
    },
    {
        slot: 2,
        kicker: 'Premio 2',
        title: 'Video más creativo',
        award: 'Un libro de pestañas FERUMI + pegamento + pinza.',
        rule: 'Se elegirá la participación más original, creativa y bien producida.'
    },
    {
        slot: 3,
        kicker: 'Premio 3',
        title: 'Sorteo entre participantes',
        award: 'Una bandeja de pestañas FERUMI.',
        rule: 'Se seleccionará al azar entre todas las participantes que cumplan los requisitos.'
    },
    {
        slot: 4,
        kicker: 'Premio 4',
        title: 'Mejor presentación',
        award: 'Un libro de pestañas FERUMI.',
        rule: 'Se premiará a quien mejor presente visualmente la caja, los productos y los detalles del packaging.'
    },
    {
        slot: 5,
        kicker: 'Premio 5',
        title: 'Participación destacada',
        award: 'Una mini pestaña FERUMI.',
        rule: 'El equipo FERUMI seleccionará una participación especial por su originalidad o por transmitir una experiencia destacada con la marca.'
    }
];

const PLATFORM_LABEL = {
    tiktok: 'TikTok',
    instagram: 'Instagram',
    facebook: 'Facebook',
    youtube: 'YouTube',
    other: 'Enlace'
};

const entrySchema = new mongoose.Schema({
    code: { type: String, required: true, unique: true },
    seq: { type: Number, required: true, unique: true },
    name: { type: String, required: true },
    phone: { type: String, required: true },
    phoneKey: { type: String, required: true, unique: true, select: false },
    status: { type: String, required: true, default: 'active', enum: ['active'] },
    formKey: { type: String, required: true, unique: true, select: false },
    claimHash: { type: String, required: true, select: false },
    claimEnc: { type: String, required: true, select: false },
    ipHash: { type: String, select: false }
}, { timestamps: true, collection: 'drop001_entries' });

entrySchema.index({ status: 1, createdAt: -1 });

const videoSchema = new mongoose.Schema({
    entry: { type: mongoose.Schema.Types.ObjectId, ref: 'Drop001Entry', required: true },
    url: { type: String, required: true },
    platform: { type: String, required: true, enum: ['tiktok', 'instagram', 'facebook', 'youtube', 'other'] }
}, { timestamps: { createdAt: true, updatedAt: false }, collection: 'drop001_videos' });

videoSchema.index({ entry: 1, url: 1 }, { unique: true });
videoSchema.index({ entry: 1, _id: 1 });

const counterSchema = new mongoose.Schema({
    key: { type: String, required: true, unique: true },
    seq: { type: Number, required: true, default: 0 }
}, { collection: 'drop001_counters' });

const prizeSchema = new mongoose.Schema({
    slot: { type: Number, required: true, unique: true, min: 1, max: 5 },
    imageUrl: { type: String, default: '' },
    updatedAt: { type: Date, default: Date.now }
}, { collection: 'drop001_prizes' });

const rateSchema = new mongoose.Schema({
    key: { type: String, required: true, unique: true },
    count: { type: Number, default: 0 },
    windowStart: { type: Number, default: 0 }
}, { collection: 'drop001_rates' });

function model(name, schema) {
    return mongoose.models[name] || mongoose.model(name, schema);
}

const Entry = model('Drop001Entry', entrySchema);
const Video = model('Drop001Video', videoSchema);
const Counter = model('Drop001Counter', counterSchema);
const Prize = model('Drop001Prize', prizeSchema);
const Rate = model('Drop001Rate', rateSchema);

let readyPromise = null;

function ready() {
    if (!readyPromise) {
        readyPromise = Promise.all([
            Entry.init(),
            Video.init(),
            Counter.init(),
            Prize.init(),
            Rate.init()
        ]).catch((err) => {
            readyPromise = null;
            throw err;
        });
    }
    return readyPromise;
}

function secretKey() {
    const secret = process.env.SESSION_SECRET || process.env.DROP001_SECRET;
    if (!secret && process.env.NODE_ENV === 'production') {
        throw new Error('Falta SESSION_SECRET');
    }
    return crypto.createHash('sha256').update(String(secret || 'ferumi-drop001-dev')).digest();
}

function safeEqual(a, b) {
    const left = Buffer.from(String(a || ''));
    const right = Buffer.from(String(b || ''));
    if (left.length !== right.length || left.length === 0) return false;
    return crypto.timingSafeEqual(left, right);
}

function encrypt(text) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', secretKey(), iv);
    const enc = Buffer.concat([cipher.update(String(text), 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([iv, tag, enc]).toString('base64url');
}

function decrypt(payload) {
    const buf = Buffer.from(String(payload || ''), 'base64url');
    if (buf.length < 29) throw new Error('payload');
    const iv = buf.subarray(0, 12);
    const tag = buf.subarray(12, 28);
    const enc = buf.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', secretKey(), iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]).toString('utf8');
}

function issueForm(at = Date.now()) {
    const nonce = crypto.randomBytes(9).toString('hex');
    const body = `${at}.${nonce}`;
    const sig = crypto.createHmac('sha256', secretKey()).update(body).digest('hex');
    return `${body}.${sig}`;
}

function readForm(token, now = Date.now()) {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return { error: 'El formulario venció. Actualizá la página.' };
    const [issuedAt, nonce, sig] = parts;
    if (!/^\d+$/.test(issuedAt) || !/^[a-f0-9]+$/i.test(nonce) || !/^[a-f0-9]{64}$/i.test(sig)) {
        return { error: 'El formulario venció. Actualizá la página.' };
    }
    const body = `${issuedAt}.${nonce}`;
    const expected = crypto.createHmac('sha256', secretKey()).update(body).digest('hex');
    if (!safeEqual(expected, sig)) return { error: 'El formulario venció. Actualizá la página.' };
    const age = now - Number(issuedAt);
    if (age < FORM_MIN_AGE_MS) return { error: 'Esperá un segundo y volvé a enviar tu participación.' };
    if (age > FORM_MAX_AGE_MS) return { error: 'El formulario venció. Actualizá la página.' };
    return { formKey: crypto.createHash('sha256').update(body).digest('hex') };
}

function makeClaim() {
    const bytes = crypto.randomBytes(10);
    let out = '';
    for (let i = 0; i < bytes.length; i += 1) out += CLAIM_ALPHABET[bytes[i] % CLAIM_ALPHABET.length];
    return out;
}

function hashClaim(claim) {
    return crypto.createHmac('sha256', secretKey()).update(String(claim)).digest('hex');
}

function verifyClaim(claim, hash) {
    if (!claim || !hash) return false;
    return safeEqual(hashClaim(claim), hash);
}

function normalizeClaim(input) {
    return String(input || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function formatCode(seq) {
    return `${CODE_PREFIX}${String(seq).padStart(4, '0')}`;
}

function normalizeCode(input) {
    const raw = String(input || '').toUpperCase().replace(/\s+/g, '');
    if (/^\d{1,6}$/.test(raw)) return formatCode(Number(raw));
    const match = raw.match(/^FERUMI-DROP0*01-(\d{1,6})$/);
    if (match) return formatCode(Number(match[1]));
    return raw;
}

function normalizeName(input) {
    const name = String(input || '').replace(/\s+/g, ' ').trim();
    if (name.length < 5 || name.length > 80) return { error: 'Escribí tu nombre y apellido.' };
    if (/[<>]/.test(name) || /https?:|www\./i.test(name)) return { error: 'Revisá el nombre y apellido.' };
    if (!/^[\p{L}\p{M}][\p{L}\p{M}'.\- ]{1,78}[\p{L}\p{M}.]$/u.test(name)) {
        return { error: 'El nombre solo puede tener letras.' };
    }
    const parts = name.split(' ').filter((part) => part.replace(/[^\p{L}\p{M}]/gu, '').length >= 2);
    if (parts.length < 2) return { error: 'Escribí tu nombre y tu apellido.' };
    return { value: name };
}

function canonicalPhone(digits) {
    if (digits.startsWith('595') && digits.length >= 11 && digits.length <= 13) return digits;
    if (digits.startsWith('0') && digits.length === 10) return `595${digits.slice(1)}`;
    if (digits.length === 9 && digits.startsWith('9')) return `595${digits}`;
    if (digits.length >= 8 && digits.length <= 15) return digits;
    return '';
}

function normalizePhone(input) {
    const phone = String(input || '').trim().replace(/\s+/g, ' ').slice(0, 24);
    if (!/^[+\d][\d\s().-]{6,22}$/.test(phone)) {
        return { error: 'Escribí un número de teléfono o WhatsApp válido.' };
    }
    const digits = phone.replace(/\D/g, '');
    if (digits.length < 8 || digits.length > 15 || /^(\d)\1+$/.test(digits) || /^123456789?0?$/.test(digits)) {
        return { error: 'Escribí un número de teléfono o WhatsApp válido.' };
    }
    const phoneKey = canonicalPhone(digits);
    if (!phoneKey) return { error: 'Escribí un número de teléfono o WhatsApp válido.' };
    return { phone, phoneKey };
}

function blockedHost(hostname) {
    const host = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
    if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) return true;
    if (host === '0.0.0.0' || host === '::1' || host === '::') return true;
    const match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!match) return false;
    const parts = match.slice(1).map(Number);
    if (parts.some((n) => n > 255)) return true;
    const [a, b] = parts;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    return false;
}

function platformOf(hostname) {
    const host = String(hostname || '').toLowerCase().replace(/^www\./, '');
    if (host === 'tiktok.com' || host.endsWith('.tiktok.com')) return 'tiktok';
    if (host === 'instagram.com' || host.endsWith('.instagram.com') || host === 'instagr.am') return 'instagram';
    if (host === 'facebook.com' || host.endsWith('.facebook.com') || host === 'fb.watch' || host.endsWith('.fb.watch') || host === 'fb.com' || host === 'fb.me') {
        return 'facebook';
    }
    if (host === 'youtube.com' || host.endsWith('.youtube.com') || host === 'youtu.be' || host === 'youtube-nocookie.com') return 'youtube';
    return 'other';
}

function looksLikePost(platform, url) {
    const path = url.pathname.toLowerCase();
    const host = url.hostname.toLowerCase().replace(/^www\./, '');
    const slash = `${path}${path.endsWith('/') ? '' : '/'}`;
    if (platform === 'tiktok') {
        if (host === 'vm.tiktok.com' || host === 'vt.tiktok.com') return path.length > 1;
        if (path.includes('/video/')) return true;
        return /^\/t\/[^/]+/.test(path);
    }
    if (platform === 'instagram') return /\/(reel|p|tv|share|stories)\//.test(slash);
    if (platform === 'facebook') {
        if (host === 'fb.watch' || host === 'fb.me' || host === 'fb.com') return path.length > 1;
        if (url.searchParams.get('v') || url.searchParams.get('story_fbid')) return true;
        return /\/(reel|videos|watch|share|posts|permalink)\//.test(slash) || path.includes('story.php') || path.includes('permalink.php');
    }
    if (platform === 'youtube') {
        if (host === 'youtu.be') return /^\/[\w-]{6,}/.test(path);
        if (url.searchParams.get('v')) return true;
        return /^\/(shorts|embed|live|watch)\//.test(path);
    }
    return path.length > 1 || url.search.length > 1;
}

function classifyUrl(input) {
    let value = String(input || '').trim();
    if (!value) return { empty: true };
    if (value.length > 900) return { error: 'El enlace es demasiado largo.' };
    if (/[\s<>]/.test(value) || /^(javascript|data|file):/i.test(value)) {
        return { error: 'Pegá un enlace público válido.' };
    }
    if (!/^https?:\/\//i.test(value)) value = `https://${value}`;
    let url;
    try { url = new URL(value); } catch { return { error: 'Pegá un enlace público válido.' }; }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return { error: 'Pegá un enlace público válido.' };
    if (url.username || url.password) return { error: 'Pegá un enlace público válido.' };
    if (url.port && url.port !== '80' && url.port !== '443') return { error: 'Pegá un enlace público válido.' };
    if (blockedHost(url.hostname) || !url.hostname.includes('.')) return { error: 'Pegá un enlace público válido.' };
    const platform = platformOf(url.hostname);
    if (!looksLikePost(platform, url)) {
        return { error: 'Pegá el enlace de la publicación, no solo el de la red o del perfil.' };
    }
    const params = new URLSearchParams(url.search);
    [...params.keys()].forEach((key) => {
        if (/^(utm_|fbclid$|igshid$|igsh$|si$|mibextid$|feature$)/i.test(key)) params.delete(key);
    });
    const search = params.toString();
    let path = url.pathname || '/';
    if (path.length > 1 && path.endsWith('/')) path = path.slice(0, -1);
    const host = url.hostname.toLowerCase().replace(/^www\./, '');
    const canonical = `https://${host}${path}${search ? `?${search}` : ''}`;
    if (canonical.length > 800) return { error: 'El enlace es demasiado largo.' };
    return { url: canonical, platform };
}

function readLinkInputs(body) {
    const raw = body && body.enlaces !== undefined ? body.enlaces : body && body.links;
    if (raw == null || raw === '') return [];
    const list = Array.isArray(raw) ? raw : [raw];
    return list.map((item) => (item == null ? '' : String(item)));
}

function collectLinks(body) {
    const inputs = readLinkInputs(body);
    if (inputs.length > MAX_LINKS_PER_SUBMIT) {
        return { error: `Podés agregar hasta ${MAX_LINKS_PER_SUBMIT} enlaces por vez. Si tenés más, sumalos después con tu clave.` };
    }
    const links = [];
    const seen = new Set();
    for (let i = 0; i < inputs.length; i += 1) {
        const parsed = classifyUrl(inputs[i]);
        if (parsed.empty) continue;
        if (parsed.error) return { error: inputs.length > 1 ? `Enlace ${i + 1}: ${parsed.error}` : parsed.error };
        if (seen.has(parsed.url)) continue;
        seen.add(parsed.url);
        links.push({ url: parsed.url, platform: parsed.platform });
    }
    if (!links.length) return { error: 'Agregá el enlace de tu publicación.' };
    return { links };
}

function acceptedTerms(value) {
    return value === true || value === '1' || value === 'on' || value === 'true' || value === 'si';
}

function honeypotFilled(body) {
    const value = body && (body.company_website || body.website || body.company);
    return Boolean(String(value || '').trim());
}

function hostOf(url) {
    try { return new URL(url).hostname.replace(/^www\./, ''); } catch { return 'Enlace'; }
}

function labelVideos(videos) {
    const counts = {};
    (videos || []).forEach((video) => {
        const key = video.platform === 'other' ? `other:${hostOf(video.url)}` : video.platform;
        counts[key] = (counts[key] || 0) + 1;
    });
    const seen = {};
    return (videos || []).map((video) => {
        const key = video.platform === 'other' ? `other:${hostOf(video.url)}` : video.platform;
        seen[key] = (seen[key] || 0) + 1;
        const base = video.platform === 'other' ? hostOf(video.url) : (PLATFORM_LABEL[video.platform] || 'Enlace');
        const label = counts[key] > 1 && seen[key] > 1 ? `${base} ${seen[key]}` : base;
        return { url: video.url, platform: video.platform, label };
    });
}

function presentPublic(entry, videos) {
    return {
        name: entry.name,
        code: entry.code,
        videos: labelVideos(videos)
    };
}

function presentTicket(entry, videos, claim) {
    const ticket = presentPublic(entry, videos);
    if (claim) ticket.claim = claim;
    return ticket;
}

function formatWhen(date) {
    try {
        return new Intl.DateTimeFormat('es-PY', {
            timeZone: 'America/Asuncion',
            day: '2-digit',
            month: '2-digit',
            year: 'numeric',
            hour: '2-digit',
            minute: '2-digit'
        }).format(new Date(date));
    } catch {
        return '';
    }
}

function presentAdmin(entry, videos) {
    return {
        id: String(entry._id),
        name: entry.name,
        phone: entry.phone,
        code: entry.code,
        status: entry.status || 'active',
        createdAt: entry.createdAt,
        createdLabel: formatWhen(entry.createdAt),
        videos: labelVideos(videos)
    };
}

function ipHash(ip) {
    return crypto.createHmac('sha256', secretKey()).update(String(ip || 'unknown')).digest('hex').slice(0, 32);
}

async function limited(key, limit, windowMs, depth = 0) {
    if (depth > 2) return true;
    const now = Date.now();
    let doc = await Rate.findOne({ key }).lean();
    if (!doc || now - Number(doc.windowStart || 0) >= windowMs) {
        await Rate.findOneAndUpdate(
            { key },
            { $set: { count: 1, windowStart: now } },
            { upsert: true }
        );
        return false;
    }
    doc = await Rate.findOneAndUpdate(
        { key, windowStart: doc.windowStart },
        { $inc: { count: 1 } },
        { new: true }
    ).lean();
    if (!doc) return limited(key, limit, windowMs, depth + 1);
    return doc.count > limit;
}

async function assertRate(scope, ip) {
    const hash = ipHash(ip);
    const burst = await limited(`${scope}:15:${hash}`, scope === 'reg' ? 15 : 30, 15 * 60 * 1000);
    if (burst) return { error: 'Demasiados envíos seguidos. Esperá unos minutos y probá de nuevo.', status: 429 };
    if (scope === 'reg') {
        const day = await limited(`reg:day:${hash}`, 40, 24 * 60 * 60 * 1000);
        if (day) return { error: 'Llegaste al límite de envíos de hoy. Probá de nuevo mañana.', status: 429 };
    }
    return null;
}

function duplicateField(err) {
    if (!err || err.code !== 11000) return '';
    const field = Object.keys(err.keyPattern || {})[0];
    if (field) return field;
    const message = String(err.message || '');
    if (message.includes('phoneKey')) return 'phoneKey';
    if (message.includes('formKey')) return 'formKey';
    if (message.includes('code')) return 'code';
    if (message.includes('seq')) return 'seq';
    return 'dup';
}

async function nextSeq() {
    for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
            const doc = await Counter.findOneAndUpdate(
                { key: 'drop001' },
                { $inc: { seq: 1 } },
                { new: true, upsert: true }
            );
            if (doc && doc.seq) return doc.seq;
        } catch (err) {
            if (err && err.code === 11000) continue;
            throw err;
        }
    }
    throw new Error('No se pudo generar el número de participación.');
}

async function videosOf(entryId) {
    return Video.find({ entry: entryId }).select('url platform').sort({ _id: 1 }).lean();
}

async function groupVideos(ids) {
    const map = new Map();
    if (!ids.length) return map;
    const videos = await Video.find({ entry: { $in: ids } }).select('entry url platform').sort({ _id: 1 }).lean();
    videos.forEach((video) => {
        const key = String(video.entry);
        if (!map.has(key)) map.set(key, []);
        map.get(key).push(video);
    });
    return map;
}

async function replay(entry) {
    const full = await Entry.findById(entry._id).select('+claimEnc +claimHash name code status createdAt');
    if (!full || full.status !== 'active') return null;
    let claim = '';
    try { claim = decrypt(full.claimEnc); } catch { claim = ''; }
    if (claim && !verifyClaim(claim, full.claimHash)) claim = '';
    const videos = await videosOf(full._id);
    return { ok: true, status: 200, replay: true, entry: full, videos, claim };
}

async function register({ body, ip }) {
    await ready();
    if (honeypotFilled(body)) {
        return { ok: false, status: 400, error: 'No pudimos enviar el formulario. Revisá los datos e intentá de nuevo.' };
    }
    const form = readForm(body && body.formToken);
    if (form.error) return { ok: false, status: 400, error: form.error };
    const rate = await assertRate('reg', ip);
    if (rate) return { ok: false, status: rate.status, error: rate.error };

    const existingForm = await Entry.findOne({ formKey: form.formKey }).select('_id');
    if (existingForm) {
        const again = await replay(existingForm);
        if (again) return again;
    }

    const name = normalizeName(body && body.nombre);
    if (name.error) return { ok: false, status: 400, error: name.error };
    const phone = normalizePhone(body && (body.telefono || body.phone));
    if (phone.error) return { ok: false, status: 400, error: phone.error };
    const links = collectLinks(body || {});
    if (links.error) return { ok: false, status: 400, error: links.error };
    if (!acceptedTerms(body && (body.acepto !== undefined ? body.acepto : body.accept))) {
        return { ok: false, status: 400, error: 'Tenés que confirmar que compraste el DROP 001 y que aceptás las bases.' };
    }

    const samePhone = await Entry.findOne({ phoneKey: phone.phoneKey }).select('_id');
    if (samePhone) {
        return {
            ok: false,
            status: 409,
            error: 'Este número ya tiene una participación. Para sumar videos usá tu número de participación y tu clave. No se genera otro ticket.'
        };
    }

    const claim = makeClaim();
    let entry;
    try {
        const seq = await nextSeq();
        entry = await Entry.create({
            code: formatCode(seq),
            seq,
            name: name.value,
            phone: phone.phone,
            phoneKey: phone.phoneKey,
            status: 'active',
            formKey: form.formKey,
            claimHash: hashClaim(claim),
            claimEnc: encrypt(claim),
            ipHash: ipHash(ip)
        });
    } catch (err) {
        const field = duplicateField(err);
        if (field === 'formKey') {
            const winner = await Entry.findOne({ formKey: form.formKey }).select('_id');
            if (winner) {
                const again = await replay(winner);
                if (again) return again;
            }
        }
        if (field === 'phoneKey') {
            return {
                ok: false,
                status: 409,
                error: 'Este número ya tiene una participación. Para sumar videos usá tu número de participación y tu clave. No se genera otro ticket.'
            };
        }
        if (field === 'code' || field === 'seq') {
            return { ok: false, status: 409, error: 'No pudimos generar el número. Volvé a enviar el formulario.' };
        }
        throw err;
    }

    try {
        await Video.insertMany(links.links.map((link) => ({
            entry: entry._id,
            url: link.url,
            platform: link.platform
        })));
    } catch (err) {
        await Video.deleteMany({ entry: entry._id });
        await Entry.deleteOne({ _id: entry._id });
        if (duplicateField(err)) return { ok: false, status: 400, error: 'Ese enlace ya estaba cargado. Actualizá la página e intentá de nuevo.' };
        throw err;
    }

    const videos = await videosOf(entry._id);
    return { ok: true, status: 201, entry, videos, claim };
}

async function entryFromClaim(code, claim) {
    const normalized = normalizeCode(code);
    if (!/^FERUMI-DROP001-\d{4,6}$/.test(normalized)) {
        return { error: 'Revisá el número de participación. Tiene esta forma: FERUMI-DROP001-0001.', status: 400 };
    }
    const clave = normalizeClaim(claim);
    if (clave.length < 8) return { error: 'El número de participación o la clave no coinciden.', status: 403 };
    const entry = await Entry.findOne({ code: normalized, status: 'active' }).select('+claimHash name code status createdAt phone');
    if (!entry || !verifyClaim(clave, entry.claimHash)) {
        return { error: 'El número de participación o la clave no coinciden.', status: 403 };
    }
    return { entry, claim: clave };
}

async function addVideos({ body, ip, cookie }) {
    await ready();
    const rate = await assertRate('add', ip);
    if (rate) return { ok: false, status: rate.status, error: rate.error };
    const links = collectLinks(body || {});
    if (links.error) return { ok: false, status: 400, error: links.error };

    let entry = null;
    let claim = '';
    const manualCode = String((body && (body.codigo || body.code)) || '').trim();
    const manualClaim = String((body && (body.clave || body.claim)) || '').trim();
    if (manualCode || manualClaim) {
        const found = await entryFromClaim(manualCode, manualClaim);
        if (found.error) {
            const guess = await limited(`claim:${ipHash(ip)}:${normalizeCode(manualCode)}`, 8, 15 * 60 * 1000);
            if (guess) return { ok: false, status: 429, error: 'Demasiados intentos. Esperá unos minutos y probá de nuevo.' };
            return { ok: false, status: found.status, error: found.error };
        }
        entry = found.entry;
        claim = found.claim;
    } else if (cookie && cookie.id && cookie.claim && cookie.exp > Date.now()) {
        const fromCookie = await Entry.findById(cookie.id).select('+claimHash name code status createdAt');
        if (fromCookie && fromCookie.status === 'active' && verifyClaim(normalizeClaim(cookie.claim), fromCookie.claimHash)) {
            entry = fromCookie;
            claim = normalizeClaim(cookie.claim);
        }
    }
    if (!entry) {
        return { ok: false, status: 403, error: 'El número de participación o la clave no coinciden.' };
    }

    const current = await videosOf(entry._id);
    const owned = new Set(current.map((video) => video.url));
    const fresh = links.links.filter((link) => !owned.has(link.url));
    if (!fresh.length) {
        return {
            ok: true,
            status: 200,
            entry,
            videos: current,
            claim,
            added: 0,
            notice: 'Esos enlaces ya estaban en tu participación.'
        };
    }
    if (current.length + fresh.length > MAX_LINKS_PER_ENTRY) {
        return { ok: false, status: 400, error: 'Llegaste al máximo de enlaces de esta participación. Escribinos si necesitás sumar más.' };
    }
    try {
        await Video.insertMany(fresh.map((link) => ({
            entry: entry._id,
            url: link.url,
            platform: link.platform
        })));
    } catch (err) {
        if (!duplicateField(err)) throw err;
    }
    const videos = await videosOf(entry._id);
    return {
        ok: true,
        status: 200,
        entry,
        videos,
        claim,
        added: fresh.length,
        notice: 'Sumamos los videos a tu misma participación.'
    };
}

async function listPublic({ page = 1, limit = 12 } = {}) {
    await ready();
    const size = Math.min(24, Math.max(1, Number(limit) || 12));
    const current = Math.min(500, Math.max(1, Number(page) || 1));
    const filter = { status: 'active' };
    const total = await Entry.countDocuments(filter);
    const pages = total ? Math.ceil(total / size) : 0;
    const entries = await Entry.find(filter)
        .sort({ createdAt: -1, _id: -1 })
        .skip((current - 1) * size)
        .limit(size)
        .select('name code createdAt')
        .lean();
    const grouped = await groupVideos(entries.map((entry) => entry._id));
    return {
        page: current,
        limit: size,
        total,
        pages,
        participants: entries.map((entry) => presentPublic(entry, grouped.get(String(entry._id)) || []))
    };
}

function escapeRegex(value) {
    return String(value || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const SORTS = {
    recientes: { createdAt: -1, _id: -1 },
    antiguas: { createdAt: 1, _id: 1 },
    nombre: { name: 1, createdAt: -1 },
    numero: { seq: 1 }
};

async function adminList({ q = '', orden = 'recientes', plataforma = '', page = 1 } = {}) {
    await ready();
    const sort = SORTS[orden] || SORTS.recientes;
    const size = 20;
    const current = Math.min(500, Math.max(1, Number(page) || 1));
    const filter = { status: 'active' };
    const query = String(q || '').trim().slice(0, 80);
    if (query) {
        const or = [
            { name: new RegExp(escapeRegex(query), 'i') },
            { code: new RegExp(escapeRegex(query.toUpperCase()), 'i') }
        ];
        const digits = query.replace(/\D/g, '');
        if (digits.length >= 4) {
            const key = canonicalPhone(digits) || digits;
            or.push({ phoneKey: new RegExp(escapeRegex(key)) });
            or.push({ phone: new RegExp(escapeRegex(digits)) });
        }
        filter.$or = or;
    }
    const platform = ['tiktok', 'instagram', 'facebook', 'youtube', 'other'].includes(plataforma) ? plataforma : '';
    if (platform) {
        const ids = await Video.distinct('entry', { platform });
        filter._id = { $in: ids };
    }
    const total = await Entry.countDocuments(filter);
    const pages = total ? Math.ceil(total / size) : 0;
    const entries = await Entry.find(filter)
        .sort(sort)
        .collation({ locale: 'es', strength: 1 })
        .skip((current - 1) * size)
        .limit(size)
        .select('name phone code status createdAt seq')
        .lean();
    const grouped = await groupVideos(entries.map((entry) => entry._id));
    return {
        q: query,
        orden: SORTS[orden] ? orden : 'recientes',
        plataforma: platform,
        page: current,
        pages,
        total,
        rows: entries.map((entry) => presentAdmin(entry, grouped.get(String(entry._id)) || []))
    };
}

async function stats() {
    await ready();
    const [participants, videos] = await Promise.all([
        Entry.countDocuments({ status: 'active' }),
        Video.countDocuments()
    ]);
    return { participants, videos };
}

function csvCell(value) {
    let text = String(value ?? '');
    if (/^[=+\-@]/.test(text)) text = `'${text}`;
    if (/[",\n\r]/.test(text)) return `"${text.replace(/"/g, '""')}"`;
    return text;
}

async function exportRows({ q, orden, plataforma } = {}) {
    const first = await adminList({ q, orden, plataforma, page: 1 });
    const pages = Math.min(first.pages || 1, 500);
    const rows = first.rows.slice();
    for (let page = 2; page <= pages; page += 1) {
        const next = await adminList({ q, orden, plataforma, page });
        rows.push(...next.rows);
    }
    const header = ['codigo', 'nombre', 'telefono', 'fecha_registro', 'estado', 'cantidad_videos', 'enlaces'];
    const lines = [header.join(',')];
    rows.forEach((row) => {
        lines.push([
            row.code,
            row.name,
            row.phone,
            row.createdLabel,
            'activo',
            row.videos.length,
            row.videos.map((video) => video.url).join(' | ')
        ].map(csvCell).join(','));
    });
    return `\uFEFF${lines.join('\r\n')}\r\n`;
}

function validId(id) {
    return /^[a-f0-9]{24}$/i.test(String(id || ''));
}

async function removeEntry(id) {
    await ready();
    if (!validId(id)) return false;
    const entry = await Entry.findById(id).select('_id');
    if (!entry) return false;
    await Video.deleteMany({ entry: entry._id });
    await Entry.deleteOne({ _id: entry._id });
    return true;
}

async function rotateClaim(id) {
    await ready();
    if (!validId(id)) return null;
    const claim = makeClaim();
    const updated = await Entry.findOneAndUpdate(
        { _id: id, status: 'active' },
        { $set: { claimHash: hashClaim(claim), claimEnc: encrypt(claim) } },
        { new: true }
    ).select('code');
    if (!updated) return null;
    return { code: updated.code, claim };
}

async function listPrizes() {
    await ready();
    const saved = await Prize.find().lean();
    const bySlot = new Map(saved.map((prize) => [prize.slot, prize]));
    return PRIZES.map((prize) => ({
        ...prize,
        imageUrl: (bySlot.get(prize.slot) && bySlot.get(prize.slot).imageUrl) || ''
    }));
}

function usableImageUrl(input) {
    const value = String(input || '').trim();
    if (!value) return '';
    if (value.length > 1000) return null;
    let url;
    try { url = new URL(value); } catch { return null; }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    if (blockedHost(url.hostname) || url.username || url.password) return null;
    return url.toString();
}

async function savePrizeImage(slot, imageUrl) {
    await ready();
    const number = Number(slot);
    if (!Number.isInteger(number) || number < 1 || number > 5) return { error: 'Premio inválido.' };
    const clean = usableImageUrl(imageUrl);
    if (clean == null) return { error: 'La imagen tiene que ser un enlace http o https.' };
    await Prize.findOneAndUpdate(
        { slot: number },
        { $set: { imageUrl: clean, updatedAt: new Date() } },
        { upsert: true }
    );
    return { ok: true };
}

async function clearPrizeImage(slot) {
    await ready();
    const number = Number(slot);
    if (!Number.isInteger(number) || number < 1 || number > 5) return false;
    await Prize.findOneAndUpdate(
        { slot: number },
        { $set: { imageUrl: '', updatedAt: new Date() } },
        { upsert: true }
    );
    return true;
}

const COOKIE = 'fm_drop001';

function cookieOptions() {
    return {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        maxAge: 60 * 24 * 60 * 60 * 1000,
        path: '/participardrop-001'
    };
}

function writeSessionCookie(res, entry, claim) {
    if (!entry || !claim) return;
    const sealed = encrypt(JSON.stringify({
        id: String(entry._id),
        claim,
        exp: Date.now() + 60 * 24 * 60 * 60 * 1000
    }));
    res.cookie(COOKIE, sealed, cookieOptions());
}

function clearSessionCookie(res) {
    res.clearCookie(COOKIE, { path: '/participardrop-001' });
}

function readSessionCookie(req) {
    const raw = req.cookies && req.cookies[COOKIE];
    if (!raw) return null;
    try {
        const parsed = JSON.parse(decrypt(raw));
        if (!parsed || !parsed.id || !parsed.claim || !parsed.exp || parsed.exp < Date.now()) return null;
        if (!validId(parsed.id)) return null;
        return parsed;
    } catch {
        return null;
    }
}

async function ticketFromCookie(cookie) {
    if (!cookie) return null;
    await ready();
    const entry = await Entry.findById(cookie.id).select('+claimHash name code status createdAt');
    if (!entry || entry.status !== 'active') return null;
    if (!verifyClaim(normalizeClaim(cookie.claim), entry.claimHash)) return null;
    const videos = await videosOf(entry._id);
    return presentTicket(entry, videos, normalizeClaim(cookie.claim));
}

function clientIp(req) {
    return String(req.ip || (req.socket && req.socket.remoteAddress) || '').slice(0, 80);
}

module.exports = {
    PRIZES,
    COOKIE,
    Entry,
    Video,
    ready,
    issueForm,
    readForm,
    normalizeName,
    normalizePhone,
    normalizeCode,
    classifyUrl,
    collectLinks,
    formatCode,
    presentPublic,
    presentTicket,
    presentAdmin,
    labelVideos,
    register,
    addVideos,
    listPublic,
    adminList,
    stats,
    exportRows,
    removeEntry,
    rotateClaim,
    listPrizes,
    savePrizeImage,
    clearPrizeImage,
    writeSessionCookie,
    clearSessionCookie,
    readSessionCookie,
    ticketFromCookie,
    clientIp,
    csvCell,
    formatWhen
};
