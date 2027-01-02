// =============================================
//               SERVER.JS - FERUMI
//             (PARTE 1 - INICIO)
// =============================================

// IMPORTACIONES Y CONFIGURACIÓN INICIAL
// =============================================
require('dotenv').config(); // Carga las variables de .env
const express = require('express');
const session = require('express-session');
const MongoStore = require('connect-mongo');
const path = require('path');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const multer = require('multer');
const ejs = require('ejs');
const { JSDOM } = require('jsdom');
const DOMPurify = require('dompurify');
const cloudinary = require('cloudinary').v2;
const { CloudinaryStorage } = require('multer-storage-cloudinary');
const r2 = require('./lib/r2');
const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const GoogleStrategy = require('passport-google-oauth20').Strategy; // APP: Login con Google
const jwt = require('jsonwebtoken'); // APP: Autenticación de la app móvil
const cors = require('cors'); // APP: Permite a Flutter conectarse a la API
const crypto = require('crypto'); // Para generar IDs únicos y códigos de regalo

// Inicialización de Express y DOMPurify (para seguridad)
const app = express();

// APP: Configuración de CORS para que la aplicación móvil no sea bloqueada
app.use(cors({
    origin: '*', // Permite conexiones desde la app
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));
const PORT = process.env.PORT || 3000;
app.use((req, res, next) => {
    res.setHeader('Permissions-Policy', 'geolocation=(self)');
    next();
});
const window = new JSDOM('').window;
const purify = DOMPurify(window);

// Configuración de EJS como motor de plantillas
app.set('views', path.join(__dirname, 'views'));
app.set('view engine', 'html');
app.engine('html', ejs.renderFile);

// =============================================
// CONEXIÓN A MONGODB
// =============================================
mongoose.connect(process.env.MONGODB_URI)
  .then(async () => {
      console.log('✅ Conectado a MongoDB para FERUMI');
      try {
          const moved = await require('./lib/migrate-payments').run(mongoose);
          if (moved && !moved.skipped) console.log('Medios de pago actualizados', moved.paid || 0, moved.pending || 0);
      } catch (err) {
          console.error('No se pudo actualizar pedidos históricos:', err.message);
      }
      try {
          await SiteConfig.updateMany({ aboutUsText: { $regex: brandLib.LEGACY_ABOUT_SOURCE, $options: 'i' } }, { $set: { aboutUsText: '' } });
      } catch (err) {
          console.error('No se pudo limpiar el texto de la marca:', err.message);
      }
  })
  .catch(err => console.error('❌ Error de conexión a MongoDB:', err));

// =============================================
// CONFIGURACIÓN DE CLOUDINARY (PARA FOTOS)
// =============================================
cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

// Configuración de Multer (para subir imágenes de productos)
const storage = new CloudinaryStorage({
    cloudinary: cloudinary,
    params: {
        folder: 'ferumi', // Carpeta en Cloudinary
        resource_type: 'auto',
        allowed_formats: ['jpeg', 'png', 'jpg', 'webp'],
        transformation: [
            { quality: "auto:good", fetch_format: "auto" }
        ]
    }
});
const upload = multer({ storage: storage });
const videoUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 80 * 1024 * 1024, files: 8 },
    fileFilter: (req, file, cb) => {
        const ok = /^video\//.test(file.mimetype) || /\.(mp4|mov|webm|m4v)$/i.test(file.originalname || '');
        if (ok) cb(null, true);
        else cb(new Error('Solo se aceptan videos (mp4, mov, webm).'));
    }
});

// Helper para extraer el public_id de una URL de Cloudinary
const getPublicId = (url) => {
    try {
        if (!url || !url.includes('cloudinary')) return null;
        const parts = url.split('/');
        const versionIndex = parts.findIndex(part => part.startsWith('v'));
        if (versionIndex === -1) return null;
        const publicIdWithFormat = parts.slice(versionIndex + 1).join('/');
        return publicIdWithFormat.substring(0, publicIdWithFormat.lastIndexOf('.'));
    } catch (e) { console.error("Error extrayendo public_id:", e); return null; }
};

// =============================================
// MODELOS DE DATOS (SCHEMAS)
// =============================================

// --- Modelo de Admin (para el panel) ---
const adminUserSchema = new mongoose.Schema({
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    password: { type: String, required: true },
    username: { type: String, required: true, default: 'Admin' },
    role: { type: String, enum: ['owner', 'manager', 'operator', 'viewer'], default: 'owner' },
    waPermissions: { type: [String], default: undefined }
});

// Encriptar contraseña antes de guardar
adminUserSchema.pre('save', async function(next) {
    if (!this.isModified('password')) return next();
    this.password = await bcrypt.hash(this.password, 12);
    next();
});

const AdminUser = mongoose.model('AdminUser', adminUserSchema);

// =============================================
// MODELOS PARA LA APP MÓVIL Y GAMIFICACIÓN
// =============================================

// --- Modelo de Usuario de la App ---
// --- Modelo de Usuario de la App ---
// --- Modelo de Usuario de la App ---
const appUserSchema = new mongoose.Schema({
    googleId: { type: String, unique: true, sparse: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    password: { type: String }, 
    displayName: { type: String, required: true },
    photoUrl: { type: String },
    tickets: { type: Number, default: 0 }, 
    referralCode: { type: String, unique: true }, 
    referredBy: { type: mongoose.Schema.Types.ObjectId, ref: 'AppUser', default: null },
    
    // NUEVO: Motor Económico y Retención
    completedMissions: [{ type: String }], // Guarda misiones únicas (Ej: 'follow_ig')
    adsWatchedToday: { type: Number, default: 0 }, // Contador diario de AdMob
    lastAdDate: { type: Date, default: null }, // Para resetear el contador a medianoche
    
    createdAt: { type: Date, default: Date.now },
    lastLogin: { type: Date, default: Date.now }
});
const AppUser = mongoose.model('AppUser', appUserSchema);

// --- Modelo de Cupones (Bóveda de Canje en la App) ---
const appCouponSchema = new mongoose.Schema({
    title: { type: String, required: true }, // Ej: "15% OFF en toda la tienda"
    code: { type: String, required: true, unique: true }, // Ej: "FERUMIPRO15"
    discountPercentage: { type: Number, required: true }, // Ej: 15
    ticketCost: { type: Number, required: true }, // ¿Cuántos FerumiTickets cuesta canjearlo?
    isActive: { type: Boolean, default: true },
    createdAt: { type: Date, default: Date.now }
});
const AppCoupon = mongoose.model('AppCoupon', appCouponSchema);

// --- Modelo de Historial de Tickets ---
const ticketHistorySchema = new mongoose.Schema({
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'AppUser', required: true },
    amount: { type: Number, required: true }, // Ej: +10 (ganó) o -5 (gastó)
    reason: { type: String, required: true }, // Ej: "Vio un anuncio", "Compra en tienda", "Invitación"
    date: { type: Date, default: Date.now }
});
const TicketHistory = mongoose.model('TicketHistory', ticketHistorySchema);

// --- Modelo de Categoría ---
const categorySchema = new mongoose.Schema({
    name: { type: String, required: true, unique: true }
});

const Category = mongoose.model('Category', categorySchema);

// --- Sub-esquema para las Variantes (Ej: 30D, 40D, Tonos de base) ---
const variantSchema = new mongoose.Schema({
    name: { type: String, required: true }, // Ej: "30D", "Tono Claro"
    stock: { type: Number, default: 0 },
    photoUrl: { type: String } // Foto específica de esta variante (opcional)
});

// --- Modelo de Producto ---
const productSchema = new mongoose.Schema({
    name: { type: String, required: true },
    description: { type: String },
    costPrice: { type: Number, default: 0 }, // NUEVO: Precio de compra (costo)
    price: { type: Number, required: true, default: 0 }, // Precio de venta al público
    stock: { type: Number, default: 0 }, // NUEVO: Stock general (si el producto no tiene variantes)
    hasVariants: { type: Boolean, default: false }, // NUEVO: Indica si usa las opciones de abajo
    variants: [variantSchema], // NUEVO: Lista de variantes disponibles
    photos: [{ type: String }], // Array de URLs de Cloudinary (Fotos generales)
    videos: [{
        url: { type: String, required: true },
        key: { type: String, default: '' },
        originalName: { type: String, default: '' },
        createdAt: { type: Date, default: Date.now }
    }],
    category: { type: mongoose.Schema.Types.ObjectId, ref: 'Category', required: true },
    isFeatured: { type: Boolean, default: false }, 
    isForRent: { type: Boolean, default: false }, 
    isForSale: { type: Boolean, default: true },
    aiVisible: { type: Boolean, default: true },
    aiNotes: { type: String, default: '' },
    aiUsage: { type: String, default: '' },
    commercialTitle: { type: String, default: '' },
    subtitle: { type: String, default: '' },
    shortDescription: { type: String, default: '' },
    subcategory: { type: String, default: '' },
    brand: { type: String, default: 'FERUMI' },
    tags: [{ type: String }],
    keywords: [{ type: String }],
    sku: { type: String, default: '' },
    promoPrice: { type: Number, default: 0 },
    status: { type: String, enum: ['activo', 'oculto', 'agotado'], default: 'activo' },
    isNew: { type: Boolean, default: false },
    isOnPromo: { type: Boolean, default: false },
    displayOrder: { type: Number, default: 0 },
    photoAlts: [{ type: String }],
    slug: { type: String, default: '', index: true },
    seoTitle: { type: String, default: '' },
    seoDescription: { type: String, default: '' },
    seoKeywords: { type: String, default: '' },
    ogTitle: { type: String, default: '' },
    ogDescription: { type: String, default: '' },
    ogImage: { type: String, default: '' },
    benefits: [{ type: String }],
    features: [{ type: String }],
    howToUse: { type: String, default: '' },
    contents: { type: String, default: '' },
    faqs: [{ question: String, answer: String }],
    extraInfo: { type: String, default: '' },
    warnings: { type: String, default: '' },
    views: { type: Number, default: 0 } 
}, { timestamps: true });

const Product = mongoose.model('Product', productSchema);

const promotionSchema = new mongoose.Schema({
    title: { type: String, required: true },
    subtitle: { type: String, default: '' },
    description: { type: String, default: '' },
    commercialText: { type: String, default: '' },
    image: { type: String, default: '' },
    banner: { type: String, default: '' },
    active: { type: Boolean, default: true },
    featured: { type: Boolean, default: false },
    startsAt: { type: Date, default: null },
    endsAt: { type: Date, default: null },
    discountType: { type: String, enum: ['percent', 'amount', 'fixed_price'], default: 'percent' },
    discountValue: { type: Number, default: 0 },
    productIds: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Product' }],
    priceOverrides: [{
        productId: { type: mongoose.Schema.Types.ObjectId, ref: 'Product' },
        price: Number
    }],
    sortOrder: { type: Number, default: 0 }
}, { timestamps: true });
const Promotion = mongoose.model('Promotion', promotionSchema);
const promotionsLib = require('./lib/promotions');
const productFormLib = require('./lib/product-form');
const brandLib = require('./lib/brand');
const mediaLib = require('./lib/media');

// --- Modelo de Configuración del Sitio ---
const siteConfigSchema = new mongoose.Schema({
    configKey: { type: String, default: 'main_config', unique: true },
    whatsappNumber: { type: String, default: '595987301591' },
    whatsappMessage: { type: String, default: 'Hola, vi este producto en la web y quisiera más información: ' },
    aboutUsText: { type: String, default: '' },
    logoUrl: { type: String },
    bannerImages: [{ type: String }], // URLs de Cloudinary para el banner principal
    storeAddress: { type: String, default: 'Ferumishop, Capiatá, Ruta 1 Ex km 21 - Paraguay' },
    storeLat: { type: Number, default: -25.28646 },
    storeLng: { type: Number, default: -57.647 },
    storeMapsUrl: { type: String, default: 'https://share.google/39F8jWwL96lFY65Th' },
    motoboltMaxKm: { type: Number, default: 30 },
    instagramUrl: { type: String, default: 'https://instagram.com/ferumishop' },
    facebookUrl: { type: String, default: '' },
    tiktokUrl: { type: String, default: 'https://tiktok.com/@ferumishop' },
    brandStory: { type: String, default: '' },
    clientsLabel: { type: String, default: 'Más de 1.000 clientes' },
    clientsShort: { type: String, default: '1.000+' },
    foundedOn: { type: String, default: '11 de enero de 2026' },
    stageOn: { type: String, default: 'diciembre de 2026' },
    launchTitle: { type: String, default: '' },
    launchText: { type: String, default: '' },
    showLaunch: { type: Boolean, default: true },
    founders: [{
        name: String,
        role: String,
        bio: String
    }],
    bankName: { type: String, default: '' },
    bankAlias: { type: String, default: '' },
    bankHolder: { type: String, default: '' },
    bankNote: { type: String, default: '' },
    homeSeoTitle: { type: String, default: '' },
    homeSeoDescription: { type: String, default: '' },
    googleMerchantId: { type: String, default: '' },
    googleMerchantSourceName: { type: String, default: 'FERUMI API' },
    googleMerchantDataSource: { type: String, default: '' }
});

const SiteConfig = mongoose.model('SiteConfig', siteConfigSchema);

// --- NUEVO: Modelo de Regalo Online ---
// --- NUEVO: Modelo de Regalo Online ---
const giftSchema = new mongoose.Schema({
    senderName: { type: String, required: true }, 
    recipientName: { type: String, required: true }, 
    message: { type: String, required: true }, 
    template: { type: String, default: 'romantico' }, 
    uniqueId: { type: String, unique: true }, 
    giftCardCode: { type: String, default: null }, 
    giftCardAmount: { type: Number, default: 0 }, 
    status: { type: String, default: 'pendiente' }, 
    isRedeemed: { type: Boolean, default: false }, 
    createdAt: { type: Date, default: Date.now },
    // --- NUEVOS CAMPOS PARA CARTAS ETERNAS ---
    giftType: { type: String, default: 'basico' }, // Tipo: 1-foto, 3-fotos, 10-fotos
    spotifyUrl: { type: String, default: '' }, // Enlace de la canción
    photos: [{ type: String }] // URLs de las fotos subidas
});

const Gift = mongoose.model('Gift', giftSchema);

// --- Modelo de Sorteos Mensuales ---
const giveawaySchema = new mongoose.Schema({
    title: { type: String, required: true },
    description: { type: String, required: true },
    drawDate: { type: Date, required: true },
    photos: [{ type: String }],
    instagramUrl: { type: String },
    isActive: { type: Boolean, default: true },
    winner: { type: String, default: '' } // NUEVO: Para guardar "Ganadora de Mayo: @maria"
}, { timestamps: true });

const Giveaway = mongoose.model('Giveaway', giveawaySchema);



// --- NUEVO: Modelo de Transacciones (Caja / Finanzas) ---
// --- NUEVO: Modelo de Transacciones (Caja / Finanzas) ---
const transactionSchema = new mongoose.Schema({
    type: { type: String, enum: ['ingreso', 'egreso', 'capital'], required: true },
    description: { type: String, required: true }, 
    amount: { type: Number, required: true }, // Total pagado por el cliente
    cost: { type: Number, default: 0 }, // Costo de Reposicion
    reinvestment: { type: Number, default: 0 }, // Costo destinado a comprar producto extra
    profitNando: { type: Number, default: 0 }, // Ganancia limpia Nando
    profitMayu: { type: Number, default: 0 }, // Ganancia limpia Mayu
    date: { type: Date, default: Date.now },
    // --- DATOS DEL DELIVERY ---
    customerName: { type: String, default: 'Cliente Local' },
    customerPhone: { type: String, default: '' }, // <-- NUEVO: WhatsApp del cliente
    locationCoords: { type: String, default: '' },
    isPrinted: { type: Boolean, default: false } 
});

const Transaction = mongoose.model('Transaction', transactionSchema);



// --- Pedido web. El cobro online queda preparado para una pasarela futura. ---
const webOrderSchema = new mongoose.Schema({
    orderNumber: { type: String, unique: true, sparse: true },
    ticketCode: { type: String, unique: true, sparse: true },
    idempotencyKey: { type: String, unique: true, sparse: true },
    customerName: { type: String, required: true },
    customerEmail: { type: String, required: true },
    customerDocument: { type: String, required: true },
    customerPhone: { type: String, required: true },
    items: [{
        productId: { type: mongoose.Schema.Types.ObjectId, ref: 'Product' },
        variantName: { type: String, default: '' },
        name: { type: String },
        quantity: { type: Number },
        price: { type: Number },
        image: { type: String, default: '' }
    }],
    subtotal: { type: Number, default: 0 },
    shippingCost: { type: Number, default: 0 },
    discountAmount: { type: Number, default: 0 },
    couponCode: { type: String, default: '' },
    totalAmount: { type: Number, required: true },
    paymentRef: { type: String, default: '' },
    paymentExternalId: { type: String, default: '' },
    status: { type: String, enum: ['pendiente', 'pagado', 'cancelado'], default: 'pendiente' },
    paymentMethod: { type: String, enum: ['transferencia', 'efectivo_retiro', 'efectivo', 'mixto', 'online'], default: 'transferencia' },
    paymentStatus: { type: String, enum: ['pendiente', 'pagado', 'cancelado', 'reembolsado'], default: 'pendiente' },
    shippingMethod: { type: String, enum: ['motobolt', 'transportadora', 'retiro', 'delivery_propio'], default: 'retiro' },
    shippingAddress: { type: String, default: '' },
    shippingCity: { type: String, default: '' },
    shippingReference: { type: String, default: '' },
    shippingCoords: {
        lat: Number,
        lng: Number
    },
    shippingDistanceKm: { type: Number, default: null },
    housePhotoUrl: { type: String, default: '' },
    fulfillmentStatus: { type: String, default: 'pendiente_pago' },
    trackingEvents: [{
        status: String,
        title: String,
        detail: String,
        at: { type: Date, default: Date.now }
    }],
    stockDeducted: { type: Boolean, default: false },
    cashRegisterId: { type: mongoose.Schema.Types.ObjectId, ref: 'Transaction' },
    deletedAt: Date,
    deleteReason: String,
    deleteType: { type: String, enum: ['error', 'cancelacion', 'devolucion'] },
    paidAt: Date,
    preparedAt: Date,
    deliveredAt: Date,
    isPrinted: { type: Boolean, default: false },
    source: { type: String, default: 'web' },
    commercialStatus: { type: String, default: '' },
    financialStatus: { type: String, default: '' },
    logisticsStatus: { type: String, default: '' },
    shippingZone: { type: String, default: '' },
    shippingQuote: { type: mongoose.Schema.Types.Mixed },
    paymentIntentKey: { type: String, default: '' },
    paymentAttemptStatus: { type: String, default: '' },
    paymentAttemptAt: Date,
    paymentAttemptError: { type: String, default: '' },
    amountPaid: { type: Number, default: 0 },
    payments: [{
        amount: Number,
        method: String,
        status: String,
        receiptId: String,
        at: Date,
        by: String,
        note: String
    }],
    statusLog: [{
        domain: String,
        from: String,
        to: String,
        by: String,
        reason: String,
        at: { type: Date, default: Date.now }
    }],
    internalNotes: [{ text: String, by: String, at: { type: Date, default: Date.now } }],
    scheduledFor: Date,
    departureId: { type: String, default: '' },
    checkoutSlug: { type: String, unique: true, sparse: true },
    waFrom: { type: String, default: '', index: true },
    waPaidNotifiedAt: Date,
    waPrepNotifiedAt: Date,
    waDeliveredNotifiedAt: Date,
    createdAt: { type: Date, default: Date.now }
});

const WebOrder = mongoose.model('WebOrder', webOrderSchema);

// =============================================
// NUEVOS MODELOS: SISTEMA DE ASOCIADAS (IMPORTACIÓN B2B)
// =============================================

// --- 1. Modelo de Asociada (Revendedora / Lashista) ---
const associateSchema = new mongoose.Schema({
    fullName: { type: String, required: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    password: { type: String, required: true }, // Contraseña generada o creada por ellas
    phone: { type: String, required: true },
    instagram: { type: String }, // Para que tú verifiques quién es antes de aprobar
    status: { type: String, enum: ['pendiente', 'aprobada', 'rechazada'], default: 'pendiente' },
    createdAt: { type: Date, default: Date.now }
});

// Encriptar contraseña de asociada por seguridad
associateSchema.pre('save', async function(next) {
    if (!this.isModified('password')) return next();
    this.password = await bcrypt.hash(this.password, 12);
    next();
});

const Associate = mongoose.model('Associate', associateSchema);

// --- 2. Modelo de Producto de Importación (Catálogo Exclusivo) ---
const importProductSchema = new mongoose.Schema({
    name: { type: String, required: true },
    description: { type: String },
    costPrice: { type: Number, required: true }, // Lo que a ti te cuesta en China
    wholesalePrice: { type: Number, required: true }, // A lo que le vendes a la asociada (ej: 50.000)
    minQuantity: { type: Number, default: 1 }, // Por si le obligas a pedir de a 3, 5, etc.
    photos: [{ type: String }],
    category: { type: mongoose.Schema.Types.ObjectId, ref: 'Category' },
    isActive: { type: Boolean, default: true } // Para ocultar productos si ya no los traes
});

const ImportProduct = mongoose.model('ImportProduct', importProductSchema);

// --- 3. Modelo de Pedido de Importación ---
const importOrderSchema = new mongoose.Schema({
    associate: { type: mongoose.Schema.Types.ObjectId, ref: 'Associate', required: true },
    items: [{
        product: { type: mongoose.Schema.Types.ObjectId, ref: 'ImportProduct' },
        name: String, 
        quantity: Number,
        price: Number // Precio mayorista al momento de comprar
    }],
    totalAmount: { type: Number, required: true },
    paymentStatus: { type: String, enum: ['pendiente', 'pagado_adelantado'], default: 'pendiente' },
    // El tracking o estado del envío detallado
    shippingStatus: { type: String, enum: ['esperando_corte', 'comprado_en_origen', 'en_transito', 'en_aduana', 'listo_para_entregar', 'entregado'], default: 'esperando_corte' },
    trackingNotes: { type: String, default: 'Pedido recibido. Esperando fecha de corte para procesar la compra.' }, 
    createdAt: { type: Date, default: Date.now }
});

const ImportOrder = mongoose.model('ImportOrder', importOrderSchema);



// =============================================
// MIDDLEWARES Y PASSPORT (PARA LOGIN DE ADMIN)
// =============================================

// Middlewares básicos de Express
app.use(express.static(path.join(__dirname, 'public')));
app.use(express.urlencoded({ extended: true }));
app.use(express.json({
    verify: (req, _res, buf) => {
        const pathOnly = String(req.originalUrl || req.url || '').split('?')[0];
        if (pathOnly === '/api/whatsapp/webhook' || pathOnly.endsWith('/api/whatsapp/webhook')) {
            req.rawBody = Buffer.from(buf);
        }
    }
}));
app.use(require('cookie-parser')());

app.set('trust proxy', 1);

// Configuración de Sesión
const sessionStore = MongoStore.create({
  mongoUrl: process.env.MONGODB_URI,
  collectionName: 'sessions',
  ttl: 14 * 24 * 60 * 60 // = 14 días
});

app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    store: sessionStore,
    cookie: {
        maxAge: 14 * 24 * 60 * 60 * 1000, // 14 días
        secure: process.env.NODE_ENV === 'production',
        httpOnly: true,
        sameSite: 'lax'
    }
}));

// Configuración de Passport.js (solo para Admin)
app.use(passport.initialize());
app.use(passport.session());

// Estrategia Local de Passport (para login del admin)
passport.use(new LocalStrategy({ usernameField: 'email' }, async (email, password, done) => {
    try {
        const user = await AdminUser.findOne({ email: email.toLowerCase() });
        if (!user) {
            return done(null, false, { message: 'Email o contraseña incorrecta.' });
        }
        
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return done(null, false, { message: 'Email o contraseña incorrecta.' });
        }
        
        return done(null, user);
    } catch (err) {
        return done(err);
    }
}));

passport.serializeUser((user, done) => {
    done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
    try {
        const user = await AdminUser.findById(id);
        done(null, user);
    } catch (err) {
        done(err);
    }
});

// Middleware para proteger rutas del admin
// Middleware para proteger rutas del admin
const requireAdmin = (req, res, next) => {
    if (req.isAuthenticated() && req.user) {
        return next();
    } else {
        res.redirect('/admin/login');
    }
};

// APP: Middleware para proteger las rutas de la API móvil usando JWT
const requireAppUser = async (req, res, next) => {
    try {
        const authHeader = req.headers['authorization'];
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({ success: false, message: 'Token no proporcionado o formato inválido.' });
        }

        const token = authHeader.split(' ')[1];
        // Verifica el token JWT usando el secreto del entorno (.env)
        const decoded = jwt.verify(token, process.env.JWT_SECRET || 'ferumi_secret_token_key_2026');
        
        const user = await AppUser.findById(decoded.id);
        if (!user) {
            return res.status(401).json({ success: false, message: 'Usuario de la aplicación no encontrado.' });
        }

        req.user = user; // Guardamos el usuario autenticado de la app en la request
        next();
    } catch (err) {
        console.error('Error de autenticación JWT:', err.message);
        return res.status(401).json({ success: false, message: 'Token inválido o expirado.' });
    }
};

// =============================================
// HELPERS Y MIDDLEWARE GLOBAL (PARA EJS)
// =============================================

// Helper para formatear precio a Gs.
const formatPrice = (value) => {
    if (typeof value !== 'number') {
        value = 0;
    }
    return new Intl.NumberFormat('es-PY', {
        style: 'currency',
        currency: 'PYG',
        maximumFractionDigits: 0
    }).format(value);
};

// Middleware para pasar datos a todas las vistas (EJS)
app.use(async (req, res, next) => {
    try {
        // Carga la configuración del sitio
        let config = await SiteConfig.findOne({ configKey: 'main_config' });
        if (!config) {
            config = new SiteConfig();
            await config.save();
        }
        res.locals.siteConfig = config;
        res.locals.brand = brandLib.present(config);
        const promoDocs = await Promotion.find({ active: true }).sort({ sortOrder: 1 }).lean();
        res.locals.livePromotions = promotionsLib.liveList(promoDocs);
        res.locals.priceOf = (product) => promotionsLib.effectivePrice(product, res.locals.livePromotions);
        
        // Pasa el admin actual (si está logueado)
        res.locals.currentAdmin = req.user;
        
        // Pasa helpers
        res.locals.formatPrice = formatPrice;
        
        // Pasa info de la ruta (útil para el nav)
        res.locals.path = req.path;
        res.locals.query = req.query;
        res.locals.baseUrl = process.env.BASE_URL;
        
        next();
    } catch (err) {
        next(err);
    }
});

// =============================================
// RUTAS PÚBLICAS (FRONTEND - VISTA DEL CLIENTE)
// =============================================

// --- Página de Inicio ---
// Muestra banner, categorías y productos destacados
app.get('/', async (req, res, next) => {
    try {
        const visible = productFormLib.publicFilter();
        const featuredProducts = await Product.find({ ...visible, isFeatured: true })
            .populate('category')
            .limit(8)
            .sort({ displayOrder: 1, createdAt: -1 });

        const featuredIds = featuredProducts.map((p) => p._id);
        const newestMarked = await Product.find({ ...visible, isNew: true, _id: { $nin: featuredIds } })
            .populate('category')
            .limit(8)
            .sort({ createdAt: -1 });
        const latestProducts = newestMarked.length ? newestMarked : await Product.find({ ...visible, _id: { $nin: featuredIds } })
            .populate('category')
            .limit(8)
            .sort({ createdAt: -1 });

        const categoryDocs = await Category.find().limit(12).lean();
        const categories = await Promise.all(categoryDocs.map(async (cat) => {
            const sample = await Product.findOne({ ...visible, category: cat._id, 'photos.0': { $exists: true } })
                .sort({ isFeatured: -1, displayOrder: 1, createdAt: -1 })
                .select('photos')
                .lean();
            return { ...cat, cover: sample && sample.photos ? mediaLib.cdn(sample.photos[0], 'w_640,h_800,c_fill,g_auto,q_auto,f_auto') : '' };
        }));
        
        res.render('public/index', {
            pageTitle: 'Inicio',
            featuredProducts,
            latestProducts,
            categories,
            heroShots: mediaLib.heroShots([...featuredProducts, ...latestProducts]),
            seoDescription: (res.locals.siteConfig && res.locals.siteConfig.homeSeoDescription) || 'FERUMI, marca paraguaya de pestañas, belleza y cosméticos. Fundación 11 de enero de 2026. Nueva etapa en diciembre de 2026.'
        });
    } catch (err) {
        next(err);
    }
});

// =============================================
// PORTAL PRIVADO: ASOCIADAS B2B
// =============================================

// --- Middleware de Seguridad para Asociadas ---
// Verifica que la sesión exista y que la cuenta esté APROBADA
const requireAssociate = async (req, res, next) => {
    if (req.session.associateId) {
        try {
            const associate = await Associate.findById(req.session.associateId);
            if (associate && associate.status === 'aprobada') {
                req.associate = associate; // Guardamos los datos de la chica en la request
                return next();
            }
        } catch (err) {
            console.error(err);
        }
    }
    req.session.error = 'Debes iniciar sesión y tu cuenta debe estar aprobada para ver el catálogo mayorista.';
    res.redirect('/asociada/login');
};

// --- Página de Inicio de Sesión ---
app.get('/asociada/login', (req, res) => {
    if (req.session.associateId) return res.redirect('/asociada/panel');
    res.render('public/asociada-login', {
        pageTitle: 'Ingreso Asociadas | FERUMI',
        error: req.session.error,
        success: req.session.success
    });
    delete req.session.error;
    delete req.session.success;
});

// --- Procesar el Inicio de Sesión ---
app.post('/asociada/login', async (req, res, next) => {
    try {
        const { email, password } = req.body;
        const associate = await Associate.findOne({ email: email.toLowerCase() });

        if (!associate) {
            req.session.error = 'El correo no está registrado.';
            return res.redirect('/asociada/login');
        }

        if (associate.status === 'pendiente') {
            req.session.error = 'Tu cuenta aún está en revisión. Te avisaremos cuando sea aprobada.';
            return res.redirect('/asociada/login');
        }

        if (associate.status === 'rechazada') {
            req.session.error = 'Tu solicitud fue rechazada por la administración.';
            return res.redirect('/asociada/login');
        }

        const isMatch = await bcrypt.compare(password, associate.password);
        if (!isMatch) {
            req.session.error = 'Contraseña incorrecta.';
            return res.redirect('/asociada/login');
        }

        // Si todo está bien, iniciamos su sesión
        req.session.associateId = associate._id;
        res.redirect('/asociada/panel');
    } catch (err) {
        req.session.error = `Error al iniciar sesión: ${err.message}`;
        res.redirect('/asociada/login');
    }
});

// --- Cerrar Sesión ---
app.get('/asociada/logout', (req, res) => {
    req.session.associateId = null;
    res.redirect('/asociada/login');
});

// --- EL PANEL PRIVADO (Catálogo y Pedidos) ---
app.get('/asociada/panel', requireAssociate, async (req, res, next) => {
    try {
        // Traemos los productos activos para importar
        const products = await ImportProduct.find({ isActive: true }).sort({ createdAt: -1 });
        // Traemos SOLO los pedidos de esta asociada
        const orders = await ImportOrder.find({ associate: req.associate._id }).sort({ createdAt: -1 });

        res.render('public/asociada-panel', {
            pageTitle: 'Mi Portal Mayorista | FERUMI',
            associate: req.associate,
            products: products,
            orders: orders,
            success: req.session.success,
            error: req.session.error
        });
        delete req.session.success;
        delete req.session.error;
    } catch (err) {
        next(err);
    }
});

// --- PROCESAR UN PEDIDO DE IMPORTACIÓN ---
app.post('/asociada/pedir', requireAssociate, async (req, res, next) => {
    try {
        const { quantities } = req.body; // Será un objeto tipo: { 'id_producto': 'cantidad' }
        let orderItems = [];
        let total = 0;

        // Revisar qué productos pidió y qué cantidad
        for (const [productId, qtyStr] of Object.entries(quantities)) {
            const qty = parseInt(qtyStr);
            if (qty > 0) {
                const product = await ImportProduct.findById(productId);
                if (product && qty >= product.minQuantity) {
                    orderItems.push({
                        product: product._id,
                        name: product.name,
                        quantity: qty,
                        price: product.wholesalePrice
                    });
                    total += (product.wholesalePrice * qty);
                }
            }
        }

        if (orderItems.length === 0) {
            req.session.error = 'No seleccionaste ningún producto o no alcanzaste la cantidad mínima exigida por producto.';
            return res.redirect('/asociada/panel');
        }

        // Crear el pedido en la base de datos
        const newOrder = new ImportOrder({
            associate: req.associate._id,
            items: orderItems,
            totalAmount: total,
            paymentStatus: 'pendiente',
            shippingStatus: 'esperando_corte',
            trackingNotes: 'Pedido recibido. Por favor, realiza el pago adelantado para asegurar tu lugar en el próximo corte.'
        });

        await newOrder.save();
        req.session.success = '¡Tu pedido de importación fue registrado con éxito! Escríbenos al WhatsApp para coordinar el pago adelantado y asegurar tu compra.';
        res.redirect('/asociada/panel');
    } catch (err) {
        req.session.error = `Hubo un error al procesar tu pedido: ${err.message}`;
        res.redirect('/asociada/panel');
    }
});


// =============================================
// RUTAS PÚBLICAS: CAPTACIÓN DE ASOCIADAS B2B
// =============================================

// --- Mostrar la página informativa y formulario ---
app.get('/asociate', async (req, res, next) => {
    try {
        res.render('public/asociate', {
            pageTitle: 'Asóciate con FERUMI | Precios Mayoristas',
            cartCount: req.session.cart ? req.session.cart.length : 0,
            success: req.session.success,
            error: req.session.error
        });
        delete req.session.success;
        delete req.session.error;
    } catch (err) {
        next(err);
    }
});

// --- Procesar la solicitud del formulario ---
app.post('/asociate/solicitar', async (req, res, next) => {
    try {
        const { fullName, email, phone, instagram, password } = req.body;
        
        // Verificar si el correo ya mandó solicitud antes
        const existingAssociate = await Associate.findOne({ email: email.toLowerCase() });
        if (existingAssociate) {
            req.session.error = 'Este correo ya ha enviado una solicitud o ya está registrado.';
            return res.redirect('/asociate');
        }

        // Crear la nueva solicitud (estado 'pendiente' por defecto)
        const newAssociate = new Associate({
            fullName: purify.sanitize(fullName),
            email: purify.sanitize(email),
            phone: purify.sanitize(phone),
            instagram: purify.sanitize(instagram),
            password: password // Se encriptará automáticamente por el modelo que hicimos en el PASO 1
        });

        await newAssociate.save();
        
        req.session.success = '¡Solicitud enviada con éxito! Revisaremos tu perfil y te contactaremos pronto.';
        res.redirect('/asociate');
    } catch (err) {
        req.session.error = `Hubo un error al procesar tu solicitud: ${err.message}`;
        res.redirect('/asociate');
    }
});


// --- Página de Tienda (Galería de Productos) ---
// Muestra todos los productos, con filtros
app.get('/tienda', async (req, res, next) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const itemsPerPage = 12;
        let query = {};
        const { q, categoria, tipo } = req.query;

        // Búsqueda por texto
        if (q) {
            const safe = String(q).slice(0, 80);
            query.$or = [
                { name: { $regex: safe, $options: 'i' } },
                { commercialTitle: { $regex: safe, $options: 'i' } },
                { sku: { $regex: safe, $options: 'i' } },
                { tags: { $regex: safe, $options: 'i' } }
            ];
        }
        query.status = { $ne: 'oculto' };

        // Filtro por categoría
        if (categoria) {
            const categoryDoc = await Category.findOne({ name: categoria });
            if (categoryDoc) {
                query.category = categoryDoc._id;
            }
        }
        
        // Filtro por tipo (Venta o Alquiler)
        if (tipo === 'venta') {
            query.isForSale = true;
        } else if (tipo === 'alquiler') {
            query.isForRent = true;
        }

        const totalProducts = await Product.countDocuments(query);
        const totalPages = Math.ceil(totalProducts / itemsPerPage);
        
        const products = await Product.find(query)
            .populate('category')
            .sort({ displayOrder: 1, createdAt: -1 })
            .skip((page - 1) * itemsPerPage)
            .limit(itemsPerPage);
            
        const categories = await Category.find();

        res.render('public/tienda', {
            pageTitle: 'Tienda',
            products,
            categories,
            currentPage: page,
            totalPages,
            query: req.query // Para mantener los filtros en la paginación
        });
    } catch (err) {
        next(err);
    }
});

// --- Página de Vista de Producto ---
// Muestra el detalle de un solo producto
app.get('/producto/:id', async (req, res, next) => {
    try {
        const key = String(req.params.id || '');
        const productQuery = mongoose.Types.ObjectId.isValid(key) && String(new mongoose.Types.ObjectId(key)) === key
            ? { _id: key }
            : { slug: key };
        const product = await Product.findOneAndUpdate(productQuery, { $inc: { views: 1 } }, { new: true })
            .populate('category');

        if (!product || product.status === 'oculto') {
            return res.status(404).render('public/error', { message: 'Producto no encontrado.' });
        }
        
        // Sanear descripción
        product.description = purify.sanitize(product.description, { USE_PROFILES: { html: true } });

        // Productos recomendados (de la misma categoría)
        const recommendedProducts = await Product.find({
            category: product.category._id,
            _id: { $ne: product._id } // Excluir el producto actual
        }).limit(4);

        const pricing = promotionsLib.effectivePrice(product, res.locals.livePromotions || []);
        res.render('public/producto-detalle', {
            pageTitle: product.seoTitle || product.commercialTitle || product.name,
            seoDescription: product.seoDescription || product.shortDescription || '',
            seoImage: product.ogImage || (product.photos && product.photos[0]) || '',
            product,
            pricing,
            recommendedProducts
        });
    } catch (err) {
        next(err);
    }
});

// --- Página de Categoría ---
// Muestra productos filtrados por una categoría
app.get('/categoria/:name', async (req, res, next) => {
    try {
        const categoryName = req.params.name;
        const category = await Category.findOne({ name: categoryName });

        if (!category) {
            return res.status(404).render('public/error', { message: 'Categoría no encontrada.' });
        }

        const products = await Product.find({ ...productFormLib.publicFilter(), category: category._id })
            .populate('category')
            .sort({ displayOrder: 1, createdAt: -1 });

        res.render('public/tienda', { // Reutilizamos la vista de la tienda
            pageTitle: `Categoría: ${category.name}`,
            products,
            categories: await Category.find(),
            currentPage: 1,
            totalPages: 1,
            query: { ...req.query, categoria: category.name }
        });
    } catch (err) {
        next(err);
    }
});

// --- Página "Sobre Nosotros" ---
app.get('/sobre-nosotros', (req, res) => {
    res.render('public/sobre-nosotros', {
        pageTitle: 'Sobre Nosotros'
    });
});

// --- Página "Contacto" ---
app.get('/contacto', (req, res) => {
    res.render('public/contacto', {
        pageTitle: 'Contacto'
    });
});

app.get(['/terminos', '/terminos-y-condiciones', '/terms'], (req, res) => {
    res.render('public/terminos', {
        pageTitle: 'Términos y condiciones'
    });
});

app.get(['/privacidad', '/politica-de-privacidad', '/privacy'], (req, res) => {
    res.render('public/privacidad', {
        pageTitle: 'Política de privacidad'
    });
});

app.get(['/eliminacion-de-datos', '/data-deletion'], (req, res) => {
    res.render('public/eliminacion-datos', {
        pageTitle: 'Eliminación de datos'
    });
});

// Ruta para la página de Enlaces (Bio Links)
app.get('/links', (req, res) => {
    res.render('public/enlaces', { pageTitle: 'FERUMI - Enlaces' });
});



// =============================================
//               SERVER.JS - FERUMI
//             (PARTE 2 - FINAL)
// =============================================


// =============================================
// RUTAS DE CHECKOUT, TRACKING Y DESPACHO
// =============================================
const registerEcommerce = require('./routes/ecommerce');
registerEcommerce(app, {
    WebOrder,
    Product,
    Transaction,
    SiteConfig,
    Gift,
    requireAdmin,
    upload,
    purify,
    onOrderPaid: (order) => require('./lib/wa-agent').notifyPaid(order),
    onOrderFulfillment: (order, action) => require('./lib/wa-agent').notifyFulfillment(order, action)
});

require('./routes/videos')(app, { Product, SiteConfig, requireAdmin });
require('./routes/google-merchant')(app, { Product, Promotion, SiteConfig, requireAdmin });

function requireBotToken(req, res, next) {
    const expected = String(process.env.BOT_API_TOKEN || '').trim();
    if (!expected) {
        return res.status(503).json({ success: false, message: 'Falta BOT_API_TOKEN en el servidor.' });
    }
    const got = String(req.get('X-Bot-Token') || req.query.token || '').trim();
    if (!got || got !== expected) {
        return res.status(401).json({ success: false, message: 'Token inválido.' });
    }
    next();
}

app.get('/api/bot/productos', requireBotToken, async (req, res, next) => {
    try {
        const products = await Product.find({ isForSale: true }).sort({ updatedAt: -1 });
        res.json({
            success: true,
            count: products.length,
            products: products.map((p) => r2.botProductJson(p))
        });
    } catch (err) {
        next(err);
    }
});

app.get('/api/bot/productos/:id', requireBotToken, async (req, res, next) => {
    try {
        const product = await Product.findById(req.params.id);
        if (!product) return res.status(404).json({ success: false, message: 'Producto no encontrado' });
        res.json({ success: true, product: r2.botProductJson(product) });
    } catch (err) {
        next(err);
    }
});

// =============================================
// RUTAS DE REGALOS (CLIENTE - NUEVO)
// =============================================

// 1. Página para crear el regalo (Formulario)
app.get('/regalos/crear', (req, res) => {
    res.render('public/crear-regalo', {
        pageTitle: 'Enviar Regalo Online'
    });
});

// 2. Procesar la creación del regalo (Estado: Pendiente)
// 2. Procesar la creación del regalo (Estado: Pendiente)
app.post('/regalos/crear', upload.array('photos', 10), async (req, res, next) => {
    try {
        const { senderName, recipientName, message, shortMessage, template, giftType, spotifyUrl, amount } = req.body;
        
        const uniqueId = 'regalo-' + crypto.randomBytes(4).toString('hex');

        // El monto extra para que gaste en la tienda (Gift Card)
        const giftAmount = parseFloat(amount || 0);

        // Determinar qué mensaje usar (Si es solo Gift Card, usamos el título corto)
        const finalMessage = giftType === 'gift-card' ? shortMessage : message;

        // Extraer las URLs de las fotos
        let uploadedPhotos = req.files ? req.files.map(f => f.path) : [];

        const newGift = new Gift({
            senderName: purify.sanitize(senderName),
            recipientName: purify.sanitize(recipientName),
            message: purify.sanitize(finalMessage || 'Un detalle especial.'),
            template: template || 'romantico',
            giftCardAmount: giftAmount,
            uniqueId: uniqueId,
            status: 'pendiente',
            giftType: giftType || '1-foto',
            spotifyUrl: purify.sanitize(spotifyUrl || ''),
            photos: uploadedPhotos
        });

        await newGift.save();

        res.redirect(`/regalos/confirmacion/${newGift._id}`);

    } catch (err) {
        next(err); 
    }
});

// 3. Página de Confirmación / Instrucciones de Pago
app.get('/regalos/confirmacion/:id', async (req, res, next) => {
    try {
        const gift = await Gift.findById(req.params.id);
        if (!gift) return res.redirect('/regalos/crear');
        
        // Calculamos el costo del servicio en base al paquete elegido
        let serviceCost = 0;
        if (gift.giftType === '1-foto') serviceCost = 5000;
        else if (gift.giftType === '3-fotos') serviceCost = 12000;
        else if (gift.giftType === '10-fotos') serviceCost = 25000;
        else if (gift.giftType === 'gift-card') serviceCost = 0; // Solo paga el monto que eligió regalar
        
        res.render('public/pago-regalo', { 
            pageTitle: 'Confirmar Regalo',
            gift: gift,
            serviceCost: serviceCost
        });
    } catch (err) {
        next(err);
    }
});

// 4. Ver el Regalo FINAL (La carta pública)
// Esta es la URL que se le comparte a la persona regalada
app.get('/ver-regalo/:uniqueId', async (req, res, next) => {
    try {
        const gift = await Gift.findOne({ uniqueId: req.params.uniqueId });
        
        // Si no existe
        if (!gift) {
            return res.status(404).render('public/error', { message: 'Regalo no encontrado o enlace incorrecto.' });
        }
        
        // Si el regalo NO está aprobado por el admin
        if (gift.status !== 'aprobado') {
            return res.render('public/error', { 
                pageTitle: 'Regalo en proceso', 
                message: '¡Sorpresa en camino! Este regalo se está preparando. El administrador aún está confirmando el envío.' 
            });
        }

        // Renderizar la vista de la carta
// --- INICIO NUEVO SISTEMA DE PLANTILLAS SEPARADAS ---
        let plantilla = 'public/vista-regalo'; // Por defecto o si eligen "Solo Gift Card"

        if (gift.template === 'romantico') {
            plantilla = 'public/regalo-romantico';
        } else if (gift.template === 'cumpleanos') {
            plantilla = 'public/regalo-cumpleanos';
        } else if (gift.template === 'elegante') {
            plantilla = 'public/regalo-elegante';
        }

        // Renderizar la vista correspondiente a lo que eligió el cliente
        res.render(plantilla, { 
            pageTitle: `Regalo para ${gift.recipientName} ❤️`,
            gift: gift 
        });
        // --- FIN NUEVO SISTEMA ---

    } catch (err) {
        next(err);
    }
});

// =============================================
// RUTAS API (PARA FUNCIONES DINÁMICAS)
// =============================================


// ==========================================
// API: MOTOR ECONÓMICO (MISIONES Y CUPONES)
// ==========================================

// --- 1. RECLAMAR TICKET POR ANUNCIO (ADMOB) ---
// Límite: 5 anuncios por día
app.post('/api/app/misiones/claim-ad', async (req, res) => {
    try {
        const { userId } = req.body;
        const user = await AppUser.findById(userId);
        
        if (!user) return res.status(404).json({ success: false, message: 'Usuario no encontrado' });

        const today = new Date();
        const lastAd = user.lastAdDate;

        // Resetear el contador si ya es otro día
        if (lastAd && (lastAd.getDate() !== today.getDate() || lastAd.getMonth() !== today.getMonth() || lastAd.getFullYear() !== today.getFullYear())) {
            user.adsWatchedToday = 0;
        }

        // Verificar el límite diario estricto para no bajar el CPC de AdMob
        if (user.adsWatchedToday >= 5) {
            return res.status(400).json({ success: false, message: 'Límite diario alcanzado. ¡Vuelve mañana para más tickets!' });
        }

        // Otorgar la recompensa
        user.adsWatchedToday += 1;
        user.lastAdDate = today;
        user.tickets += 1; // 1 Anuncio = 1 Ticket
        await user.save();

        res.json({ 
            success: true, 
            message: '¡Ticket reclamado con éxito!', 
            tickets: user.tickets,
            adsWatchedToday: user.adsWatchedToday 
        });

    } catch (err) {
        console.error('Error en claim-ad:', err);
        res.status(500).json({ success: false, message: 'Error del servidor' });
    }
});

// --- 2. RECLAMAR MISIÓN ÚNICA (Ej: Seguir en Instagram) ---
app.post('/api/app/misiones/claim-social', async (req, res) => {
    try {
        const { userId, missionId, rewardTickets } = req.body;
        // missionId puede ser: 'follow_ig', 'follow_tiktok', 'share_whatsapp'

        const user = await AppUser.findById(userId);
        if (!user) return res.status(404).json({ success: false, message: 'Usuario no encontrado' });

        // Verificamos que no haya cobrado esta misión antes
        if (user.completedMissions.includes(missionId)) {
            return res.status(400).json({ success: false, message: 'Ya reclamaste la recompensa de esta misión.' });
        }

        // Otorgamos recompensa y guardamos la memoria
        user.completedMissions.push(missionId);
        user.tickets += parseInt(rewardTickets);
        await user.save();

        res.json({ 
            success: true, 
            message: `¡Ganaste ${rewardTickets} tickets!`, 
            tickets: user.tickets,
            completedMissions: user.completedMissions 
        });

    } catch (err) {
        console.error('Error en claim-social:', err);
        res.status(500).json({ success: false, message: 'Error del servidor' });
    }
});

// --- 3. VER CUPONES DISPONIBLES EN LA BÓVEDA ---
app.get('/api/app/cupones', async (req, res) => {
    try {
        const cupones = await AppCoupon.find({ isActive: true }).sort({ ticketCost: 1 });
        res.json({ success: true, cupones });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Error al cargar los cupones' });
    }
});

// --- 4. CANJEAR TICKETS POR UN CUPÓN ---
app.post('/api/app/cupones/canjear', async (req, res) => {
    try {
        const { userId, couponId } = req.body;

        const user = await AppUser.findById(userId);
        const coupon = await AppCoupon.findById(couponId);

        if (!user || !coupon) {
            return res.status(404).json({ success: false, message: 'Datos inválidos' });
        }

        if (user.tickets < coupon.ticketCost) {
            return res.status(400).json({ success: false, message: 'No tienes suficientes FerumiTickets.' });
        }

        // Cobramos los tickets
        user.tickets -= coupon.ticketCost;
        await user.save();

        // NOTA PARA FUTURO: Aquí podríamos guardar el código en una tabla "CuponesAdquiridos" del usuario.
        // Por ahora, se lo enviamos directamente a la app.

        res.json({ 
            success: true, 
            message: '¡Canje exitoso!', 
            tickets: user.tickets,
            couponCode: coupon.code,
            discount: coupon.discountPercentage
        });

    } catch (err) {
        console.error('Error en canjear-cupon:', err);
        res.status(500).json({ success: false, message: 'Error al canjear' });
    }
});


// --- APP: API para Registro con Correo desde la Aplicación Móvil ---
app.post('/api/auth/register', async (req, res) => {
    try {
        const { name, email, password, referralCodeUsed } = req.body;

        if (!email || !password || !name) {
            return res.status(400).json({ success: false, message: 'Todos los campos son obligatorios.' });
        }

        // 1. Verificamos si ya existe alguien con ese correo
        let user = await AppUser.findOne({ email: email.toLowerCase() });
        if (user) {
            return res.status(400).json({ success: false, message: 'El correo ya está registrado.' });
        }

        // 2. Encriptamos la contraseña
        const hashedPassword = await bcrypt.hash(password, 10);

        // 3. Generar un código de referidos (Usamos Math.random para evitar errores de librerías extra)
        let uniqueReferral = 'FER-' + Math.random().toString(36).substring(2, 8).toUpperCase();
        let checkingCode = await AppUser.findOne({ referralCode: uniqueReferral });
        while (checkingCode) {
            uniqueReferral = 'FER-' + Math.random().toString(36).substring(2, 8).toUpperCase();
            checkingCode = await AppUser.findOne({ referralCode: uniqueReferral });
        }

        // 4. Lógica de recompensas si fue invitada por alguien
        let referredByUserId = null;
        if (referralCodeUsed) {
            const referrer = await AppUser.findOne({ referralCode: referralCodeUsed.toUpperCase().trim() });
            if (referrer) {
                referredByUserId = referrer._id;
                referrer.tickets += 5; // Premio para la anfitriona
                await referrer.save();
            }
        }

        // 5. Crear la usuaria con 10 tickets de regalo
        user = new AppUser({
            email: email.toLowerCase(),
            password: hashedPassword,
            displayName: name,
            tickets: 10,
            referralCode: uniqueReferral,
            referredBy: referredByUserId
        });

        await user.save();

        // 6. Emitir su "Llave" de sesión
        const token = jwt.sign(
            { id: user._id, email: user.email },
            process.env.JWT_SECRET || 'ferumi_secret_token_key_2026',
            { expiresIn: '30d' }
        );

        res.status(201).json({
            success: true,
            token,
            user: {
                id: user._id,
                displayName: user.displayName,
                email: user.email,
                photoUrl: '',
                tickets: user.tickets,
                referralCode: user.referralCode
            }
        });
    } catch (err) {
        console.error('Error crítico en /api/auth/register:', err);
        res.status(500).json({ success: false, message: 'Error interno en el servidor.' });
    }
});

// --- APP: API para Login con Correo desde la Aplicación Móvil ---
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ success: false, message: 'Correo y contraseña son obligatorios.' });
        }

        // 1. Buscamos a la usuaria
        const user = await AppUser.findOne({ email: email.toLowerCase() });
        if (!user) {
            return res.status(400).json({ success: false, message: 'Credenciales incorrectas.' });
        }

        // 2. Si se registró con Google, no tiene contraseña, le avisamos
        if (!user.password) {
            return res.status(400).json({ success: false, message: 'Esta cuenta se creó con Google. Usa el botón de Google para entrar.' });
        }

        // 3. Verificamos que la contraseña sea exactamente la misma
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({ success: false, message: 'Credenciales incorrectas.' });
        }

        user.lastLogin = new Date();
        await user.save();

        // 4. Emitir su "Llave" de sesión
        const token = jwt.sign(
            { id: user._id, email: user.email },
            process.env.JWT_SECRET || 'ferumi_secret_token_key_2026',
            { expiresIn: '30d' }
        );

        res.json({
            success: true,
            token,
            user: {
                id: user._id,
                displayName: user.displayName,
                email: user.email,
                photoUrl: user.photoUrl || '',
                tickets: user.tickets,
                referralCode: user.referralCode
            }
        });
    } catch (err) {
        console.error('Error crítico en /api/auth/login:', err);
        res.status(500).json({ success: false, message: 'Error interno en el servidor.' });
    }
});


// --- APP: API para Login / Registro con Google desde la Aplicación Móvil ---
app.post('/api/auth/google', async (req, res) => {
    try {
        const { email, displayName, photoUrl, googleId, referralCodeUsed } = req.body;

        if (!email) {
            return res.status(400).json({ success: false, message: 'El correo electrónico es obligatorio.' });
        }

        // 1. Buscar si el usuario ya existe en el ecosistema de la app
        let user = await AppUser.findOne({ email: email.toLowerCase() });

        if (!user) {
            // Generar un código de referidos exclusivo para este nuevo usuario (Ej: FER-X8Z2)
            let uniqueReferral = 'FER-' + crypto.randomBytes(2).toString('hex').toUpperCase();
            let checkingCode = await AppUser.findOne({ referralCode: uniqueReferral });
            
            // Bucle de seguridad por si de forma remota se duplica el código aleatorio
            while (checkingCode) {
                uniqueReferral = 'FER-' + crypto.randomBytes(2).toString('hex').toUpperCase();
                checkingCode = await AppUser.findOne({ referralCode: uniqueReferral });
            }

            // 2. Si ingresó el código de una amiga que la invitó, buscamos a la anfitriona
            let referredByUserId = null;
            if (referralCodeUsed) {
                const referrer = await AppUser.findOne({ referralCode: referralCodeUsed.toUpperCase().trim() });
                if (referrer) {
                    referredByUserId = referrer._id;
                    
                    // Recompensa inmediata al que invitó (+5 tickets al marcador de sorteo)
                    referrer.tickets += 5;
                    await referrer.save();

                    // Registramos la acción en el historial de la asociada/amiga que invitó
                    await new TicketHistory({
                        user: referrer._id,
                        amount: 5,
                        reason: `Invitó con éxito a una nueva usuaria (${email})`
                    }).save();
                }
            }

            // 3. Crear el perfil del nuevo usuario obsequiando 10 tickets por unirse
            user = new AppUser({
                googleId,
                email: email.toLowerCase(),
                displayName,
                photoUrl,
                tickets: 10,
                referralCode: uniqueReferral,
                referredBy: referredByUserId
            });

            await user.save();

            // Guardar el registro de los puntos ganados de bienvenida
            await new TicketHistory({
                user: user._id,
                amount: 10,
                reason: '¡Bono de bienvenida a Ferumi Shop!'
            }).save();

        } else {
            // Si el usuario ya existe, actualizamos su marca de tiempo y metadatos dinámicos
            user.lastLogin = new Date();
            if (googleId) user.googleId = googleId;
            if (photoUrl) user.photoUrl = photoUrl;
            await user.save();
        }

        // 4. Emitir el token firmado por JWT para que el smartphone recuerde la sesión por 30 días
        const token = jwt.sign(
            { id: user._id, email: user.email },
            process.env.JWT_SECRET || 'ferumi_secret_token_key_2026',
            { expiresIn: '30d' }
        );

        res.json({
            success: true,
            message: 'Autenticación procesada con éxito.',
            token,
            user: {
                id: user._id,
                displayName: user.displayName,
                email: user.email,
                photoUrl: user.photoUrl,
                tickets: user.tickets,
                referralCode: user.referralCode
            }
        });

    } catch (err) {
        console.error('Error crítico en /api/auth/google:', err);
        res.status(500).json({ success: false, message: 'Error interno en el servidor backend.' });
    }
});

// --- API para Validar Cupones / Gift Cards desde el Carrito ---
app.post('/api/regalos/validar', async (req, res) => {
    try {
        const { code } = req.body;
        if (!code) return res.json({ success: false, message: 'Código no proporcionado' });

        // Busca el regalo por el código, que esté aprobado y que NO haya sido canjeado aún
        const gift = await Gift.findOne({ 
            giftCardCode: code.toUpperCase().trim(),
            status: 'aprobado',
            isRedeemed: false 
        });

        if (gift) {
            res.json({ 
                success: true, 
                regalo: { code: gift.giftCardCode, amount: gift.giftCardAmount } 
            });
        } else {
            res.json({ success: false, message: 'Código inválido o ya utilizado' });
        }
    } catch (err) {
        res.status(500).json({ success: false, message: 'Error en el servidor' });
    }
});



// --- API para el Buscador Instantáneo ---
app.get('/api/search', async (req, res) => {
    try {
        const { q } = req.query;
        if (!q || q.length < 2) {
            return res.json([]);
        }
        
        const safe = String(q).slice(0, 80);
        const products = await Product.find({
            status: { $ne: 'oculto' },
            $or: [
                { name: { $regex: safe, $options: 'i' } },
                { commercialTitle: { $regex: safe, $options: 'i' } },
                { sku: { $regex: safe, $options: 'i' } }
            ]
        })
        .select('name commercialTitle photos _id slug')
        .limit(5);
        
        res.json(products);
    } catch (err) {
        res.status(500).json({ error: 'Error en el servidor' });
    }
});

// =============================================
// RUTAS API (EXCLUSIVAS PARA LA APP FLUTTER)
// =============================================

// --- APP: Obtener el Catálogo de Productos ---
app.get('/api/app/productos', async (req, res) => {
    try {
        const products = await Product.find({ isForSale: true })
            .populate('category')
            .sort({ createdAt: -1 });
        res.json({ success: true, products });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Error al obtener productos del servidor.' });
    }
});

// --- APP: Obtener el Sorteo Activo del Mes ---
app.get('/api/app/sorteo-activo', async (req, res) => {
    try {
        const activeGiveaway = await Giveaway.findOne({ isActive: true }).sort({ drawDate: 1 });
        if (!activeGiveaway) {
            return res.json({ success: true, giveaway: null, message: 'No hay sorteos activos en este momento.' });
        }
        res.json({ success: true, giveaway: activeGiveaway });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Error al obtener el sorteo.' });
    }
});

// --- APP: Reclamar Tickets por ver un Anuncio (Ruta Protegida) ---
app.post('/api/app/tickets/anuncio', requireAppUser, async (req, res) => {
    try {
        // req.user viene del middleware requireAppUser
        const user = req.user; 
        
        // Sumamos 2 tickets por ver el anuncio en la app
        user.tickets += 2;
        await user.save();

        // Registramos la acción en su historial financiero/gamificado
        await new TicketHistory({
            user: user._id,
            amount: 2,
            reason: 'Recompensa por visualizar anuncio patrocinado'
        }).save();

        res.json({ success: true, message: '¡Felicidades! Ganaste 2 tickets.', tickets: user.tickets });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Error al procesar la recompensa en el servidor.' });
    }
});


// =============================================
// RUTAS DEL PANEL ADMINISTRATIVO (BACKEND)
// =============================================

// --- Rutas de Login de Admin ---
app.get('/admin/login', (req, res) => {
    if (req.isAuthenticated()) {
        return res.redirect('/admin/dashboard');
    }
    const error = req.session.error;
    delete req.session.error;
    res.render('admin/login', { error });
});

app.post('/admin/login', (req, res, next) => {
    passport.authenticate('local', (err, user, info) => {
        if (err) return next(err);
        if (!user) {
            req.session.error = info.message;
            return res.redirect('/admin/login');
        }
        req.logIn(user, (err) => {
            if (err) return next(err);
            return res.redirect('/admin/dashboard');
        });
    })(req, res, next);
});

app.get('/admin/logout', requireAdmin, (req, res, next) => {
    req.logout((err) => {
        if (err) return next(err);
        res.redirect('/admin/login');
    });
});



// --- Dashboard (Página principal del Admin) ---
app.get('/admin', requireAdmin, (req, res) => res.redirect('/admin/dashboard'));

app.get('/admin/dashboard', requireAdmin, async (req, res, next) => {
    try {
        const totalProducts = await Product.countDocuments();
        const totalCategories = await Category.countDocuments();
        const pendingGifts = await Gift.countDocuments({ status: 'pendiente' });
        
        const pendingDispatch = await WebOrder.countDocuments({
            deletedAt: { $exists: false },
            fulfillmentStatus: { $in: ['pagado', 'preparando', 'preparado', 'esperando_motobolt', 'enviando', 'esperando_retiro'] }
        });
        const paidToday = await WebOrder.countDocuments({
            deletedAt: { $exists: false },
            paymentStatus: 'pagado',
            paidAt: { $gte: new Date(new Date().setHours(0,0,0,0)) }
        });
        
        const mostViewedProducts = await Product.find()
            .sort({ views: -1 })
            .limit(5)
            .populate('category');
        
        let videoBotStats = { enabled: false, used: 0, quota: 50, last: '' };
        try {
            const dash = await require('./lib/video-bot').dashboard({ Product });
            videoBotStats = {
                enabled: dash.settings.enabled,
                used: dash.quota.used,
                quota: dash.quota.quota,
                last: dash.settings.lastTickResult || ''
            };
        } catch (err) {
            console.warn('[videos] dashboard stats:', err.message);
        }

        const stats = {
            totalProducts: totalProducts,
            totalCategories: totalCategories,
            pendingGifts: pendingGifts,
            pendingDispatch,
            paidToday,
            videoBot: videoBotStats
        };

        res.render('admin/dashboard', {
            pageTitle: 'Dashboard',
            stats: stats,
            mostViewedProducts
        });
    } catch (err) {
        next(err);
    }
});

// =============================================
// GESTIÓN DE PRODUCTOS (ADMIN)
// =============================================

// --- Ver todos los productos ---
app.get('/admin/productos', requireAdmin, async (req, res, next) => {
    try {
        const products = await Product.find().populate('category').sort({ createdAt: -1 });
        const categories = await Category.find();
        
        res.render('admin/productos', {
            pageTitle: 'Gestionar Productos',
            products,
            categories,
            success: req.session.success,
            error: req.session.error
        });
        delete req.session.success;
        delete req.session.error;
    } catch (err) {
        next(err);
    }
});

// --- Añadir nuevo producto ---
// --- Añadir nuevo producto ---
// --- Añadir nuevo producto ---
app.post('/admin/productos/add', requireAdmin, upload.any(), async (req, res, next) => {
    try {
        const { name, description, costPrice, price, stock, category, isForRent, isForSale, isFeatured, hasVariants, variantNames, variantStocks } = req.body;
        
        // 1. Filtrar las fotos generales (ahora SIN LÍMITE)
        const mainPhotos = req.files ? req.files.filter(f => f.fieldname === 'photos').map(f => f.path) : [];
        
        if (mainPhotos.length === 0) {
            throw new Error('Debes subir al menos una foto general del producto.');
        }

        // 2. Construir las opciones (Variantes) y atrapar la foto de cada una
        let variantsArray = [];
        let totalVariantStock = 0;

        if (hasVariants === 'on' && variantNames) {
            const names = Array.isArray(variantNames) ? variantNames : [variantNames];
            const stocks = Array.isArray(variantStocks) ? variantStocks : [variantStocks];

            for (let i = 0; i < names.length; i++) {
                if (names[i].trim() !== '') {
                    const vStock = parseInt(stocks[i]) || 0;
                    // Buscar si subiste una foto específica para esta pestaña/tono
                    const variantFile = req.files.find(f => f.fieldname === `variantPhoto_${i}`);
                    
                    variantsArray.push({
                        name: purify.sanitize(names[i]),
                        stock: vStock,
                        photoUrl: variantFile ? variantFile.path : '' // Guarda la foto del "Efecto Anime", etc.
                    });
                    totalVariantStock += vStock;
                }
            }
        }

        const finalStock = (hasVariants === 'on') ? totalVariantStock : (parseInt(stock) || 0);

        const newProduct = new Product({
            name: purify.sanitize(name),
            description: purify.sanitize(description || '', { USE_PROFILES: { html: true } }),
            costPrice: productFormLib.money(costPrice),
            price: productFormLib.money(price),
            stock: finalStock,
            hasVariants: hasVariants === 'on',
            variants: variantsArray,
            category,
            photos: mainPhotos,
            isForRent: isForRent === 'on',
            isForSale: isForSale !== 'off',
            isFeatured: isFeatured === 'on'
        });
        productFormLib.applyContent(newProduct, req.body, purify);
        newProduct.slug = await productFormLib.uniqueSlug(Product, newProduct.slug || newProduct.name);
        newProduct.photoAlts = productFormLib.altsFor(newProduct.photos, req.body);
        if (!newProduct.isForSale && isForSale === 'on') newProduct.isForSale = true;
        
        await newProduct.save();
        req.session.success = '¡Producto añadido con éxito!';
        res.redirect('/admin/productos');
    } catch (err) {
        req.session.error = `Error al añadir producto: ${err.message}`;
        res.redirect('/admin/productos');
    }
});

// --- Página para editar un producto (GET) ---
// --- Página para editar un producto (GET) ---
app.get('/admin/producto/edit/:id', requireAdmin, async (req, res, next) => {
    try {
        const product = await Product.findById(req.params.id);
        if (!product) {
            req.session.error = 'Producto no encontrado.';
            return req.session.save(() => res.redirect('/admin/productos'));
        }
        const categories = await Category.find();
        
        res.render('admin/edit-producto', {
            pageTitle: `Editar: ${product.name}`,
            product,
            categories,
            creating: false,
            r2Configured: r2.r2Config().ok,
            success: req.session.success,
            error: req.session.error
        });
        delete req.session.success;
        delete req.session.error;
    } catch (err) {
        next(err);
    }
});

// --- Actualizar un producto (POST) ---
// --- Actualizar un producto (POST) ---
app.post('/admin/producto/edit/:id', requireAdmin, upload.any(), async (req, res, next) => {
    try {
        const { name, description, costPrice, price, stock, category, isForRent, isForSale, isFeatured, existing_photos, hasVariants, variantNames, variantStocks, existingVariantPhotos } = req.body;
        const product = await Product.findById(req.params.id);
        if (!product) throw new Error('Producto no encontrado.');

        // 1. Eliminar fotos principales que el admin desmarcó de la galería
        const photosToKeep = existing_photos ? (Array.isArray(existing_photos) ? existing_photos : [existing_photos]) : [];
        const photosToDelete = product.photos.filter(url => !photosToKeep.includes(url));
        
        for (const url of photosToDelete) {
            const publicId = getPublicId(url);
            if (publicId) await cloudinary.uploader.destroy(publicId);
        }
        
        // 2. Añadir nuevas fotos principales (SIN LÍMITE)
        const newMainPhotos = req.files ? req.files.filter(f => f.fieldname === 'new_photos').map(f => f.path) : [];
        
        // 3. Procesar las opciones (Efecto Anime, Efecto B) y sus fotos específicas
        let variantsArray = [];
        let totalVariantStock = 0;

        if (hasVariants === 'on' && variantNames) {
            const names = Array.isArray(variantNames) ? variantNames : [variantNames];
            const stocks = Array.isArray(variantStocks) ? variantStocks : [variantStocks];
            const oldVariantPhotos = existingVariantPhotos ? (Array.isArray(existingVariantPhotos) ? existingVariantPhotos : [existingVariantPhotos]) : [];

            for (let i = 0; i < names.length; i++) {
                if (names[i].trim() !== '') {
                    const vStock = parseInt(stocks[i]) || 0;
                    // Buscar si se subió una foto nueva exclusivamente para esta pestaña
                    const newVariantFile = req.files.find(f => f.fieldname === `variantPhoto_${i}`);
                    
                    let finalPhotoUrl = '';
                    if (newVariantFile) {
                        finalPhotoUrl = newVariantFile.path; // Se subió una foto nueva para el Efecto
                    } else if (oldVariantPhotos[i]) {
                        finalPhotoUrl = oldVariantPhotos[i]; // Conservar la foto que ya tenía
                    }

                    variantsArray.push({
                        name: purify.sanitize(names[i]),
                        stock: vStock,
                        photoUrl: finalPhotoUrl // Guardamos la foto en la base de datos
                    });
                    totalVariantStock += vStock;
                }
            }
        }

        const finalStock = (hasVariants === 'on') ? totalVariantStock : (parseInt(stock) || 0);

        // 4. Actualizar todo el producto
        product.name = purify.sanitize(name);
        product.description = purify.sanitize(description, { USE_PROFILES: { html: true } });
        product.costPrice = parseInt(costPrice?.toString().replace(/\./g, '')) || 0;
        product.price = parseInt(price?.toString().replace(/\./g, '')) || 0;
        product.stock = finalStock;
        product.hasVariants = hasVariants === 'on';
        product.variants = variantsArray;
        product.category = category;
        product.photos = [...photosToKeep, ...newMainPhotos]; // Guarda todas las fotos ilimitadas
        product.isForRent = isForRent === 'on';
        product.isForSale = isForSale === 'on' || isForSale === undefined;
        product.isFeatured = isFeatured === 'on';
        productFormLib.applyContent(product, req.body, purify);
        product.slug = await productFormLib.uniqueSlug(Product, product.slug || product.name, product._id);
        product.photoAlts = productFormLib.altsFor(product.photos, req.body);
        
        await product.save();
        req.session.success = '¡Producto actualizado con éxito!';
        req.session.save(() => res.redirect('/admin/productos'));
    } catch (err) {
        req.session.error = `Error al actualizar: ${err.message}`;
        req.session.save(() => res.redirect(`/admin/producto/edit/${req.params.id}`));
    }
});

app.post('/admin/producto/:id/videos', requireAdmin, (req, res, next) => {
    videoUpload.array('videos', 8)(req, res, (err) => {
        if (err) {
            req.session.error = err.message || 'No se pudo subir el video.';
            return req.session.save(() => res.redirect(`/admin/producto/edit/${req.params.id}`));
        }
        next();
    });
}, async (req, res) => {
    try {
        const product = await Product.findById(req.params.id);
        if (!product) throw new Error('Producto no encontrado.');
        const files = req.files || [];
        if (!files.length) throw new Error('Elegí al menos un video.');
        product.videos = product.videos || [];
        for (const file of files) {
            const uploaded = await r2.uploadProductVideo({
                productId: String(product._id),
                buffer: file.buffer,
                filename: file.originalname,
                contentType: file.mimetype
            });
            product.videos.push(uploaded);
        }
        await product.save();
        req.session.success = files.length === 1
            ? 'Video subido a Cloudflare R2.'
            : `${files.length} videos subidos a Cloudflare R2.`;
    } catch (err) {
        req.session.error = err.message;
    }
    req.session.save(() => res.redirect(`/admin/producto/edit/${req.params.id}`));
});

app.post('/admin/producto/:id/videos/:videoId/delete', requireAdmin, async (req, res) => {
    try {
        const product = await Product.findById(req.params.id);
        if (!product) throw new Error('Producto no encontrado.');
        const video = (product.videos || []).id(req.params.videoId);
        if (!video) throw new Error('Video no encontrado.');
        await r2.deleteProductVideo(video.key);
        video.deleteOne();
        await product.save();
        req.session.success = 'Video eliminado.';
    } catch (err) {
        req.session.error = err.message;
    }
    req.session.save(() => res.redirect(`/admin/producto/edit/${req.params.id}`));
});

// --- Eliminar un producto (POST) ---
app.post('/admin/producto/delete/:id', requireAdmin, async (req, res, next) => {
    try {
        const product = await Product.findById(req.params.id);
        if (!product) throw new Error('Producto no encontrado.');

        // Eliminar todas las fotos de Cloudinary
        for (const url of product.photos) {
            const publicId = getPublicId(url);
            if (publicId) await cloudinary.uploader.destroy(publicId);
        }
        for (const video of product.videos || []) {
            if (video.key) await r2.deleteProductVideo(video.key);
        }

        // Eliminar el producto de la base de datos
        await Product.findByIdAndDelete(req.params.id);
        
        req.session.success = '¡Producto eliminado con éxito!';
        res.redirect('/admin/productos');
    } catch (err) {
        req.session.error = `Error al eliminar: ${err.message}`;
        res.redirect('/admin/productos');
    }
});


// =============================================
// GESTIÓN DE SORTEOS (ADMIN Y PÚBLICO)
// =============================================

// --- PÚBLICO: Ver Sorteo Activo ---
// --- PÚBLICO: Ver Sorteo Activo y Ganadoras Anteriores ---
app.get('/sorteos', async (req, res, next) => {
    try {
        // Buscar el sorteo activo más próximo
        const activeGiveaway = await Giveaway.findOne({ isActive: true }).sort({ drawDate: 1 });
        
        // NUEVO: Buscar sorteos anteriores que ya tengan ganadora
        const pastWinners = await Giveaway.find({ isActive: false, winner: { $ne: '' } }).sort({ drawDate: -1 });

        res.render('public/sorteos', {
            pageTitle: 'Sorteos Mensuales FERUMI',
            giveaway: activeGiveaway,
            pastWinners: pastWinners
        });
    } catch (err) {
        next(err);
    }
});

// --- ADMIN: Ver lista de sorteos ---
app.get('/admin/sorteos', requireAdmin, async (req, res, next) => {
    try {
        const giveaways = await Giveaway.find().sort({ createdAt: -1 });
        res.render('admin/sorteos', {
            pageTitle: 'Gestionar Sorteos',
            giveaways,
            success: req.session.success,
            error: req.session.error
        });
        delete req.session.success;
        delete req.session.error;
    } catch (err) {
        next(err);
    }
});


// --- ADMIN: Registrar Ganadora de un Sorteo ---
app.post('/admin/sorteos/winner/:id', requireAdmin, async (req, res, next) => {
    try {
        const { winner } = req.body;
        // Al registrar ganadora, el sorteo ya no está "activo" para participar
        await Giveaway.findByIdAndUpdate(req.params.id, {
            winner: purify.sanitize(winner),
            isActive: false 
        });
        req.session.success = '¡Ganadora registrada con éxito!';
        res.redirect('/admin/sorteos');
    } catch (err) {
        req.session.error = `Error al registrar ganadora: ${err.message}`;
        res.redirect('/admin/sorteos');
    }
});

// --- ADMIN: Crear nuevo sorteo ---
app.post('/admin/sorteos/add', requireAdmin, upload.array('photos', 5), async (req, res, next) => {
    try {
        const { title, description, drawDate, instagramUrl } = req.body;
        
        const newGiveaway = new Giveaway({
            title: purify.sanitize(title),
            description: purify.sanitize(description, { USE_PROFILES: { html: true } }),
            drawDate: new Date(drawDate),
            instagramUrl: purify.sanitize(instagramUrl),
            photos: req.files ? req.files.map(f => f.path) : []
        });
        
        await newGiveaway.save();
        req.session.success = '¡Sorteo programado con éxito!';
        res.redirect('/admin/sorteos');
    } catch (err) {
        req.session.error = `Error al crear sorteo: ${err.message}`;
        res.redirect('/admin/sorteos');
    }
});

// --- ADMIN: Eliminar sorteo ---
app.post('/admin/sorteos/delete/:id', requireAdmin, async (req, res, next) => {
    try {
        const giveaway = await Giveaway.findById(req.params.id);
        if(giveaway) {
            for (const url of giveaway.photos) {
                const publicId = getPublicId(url);
                if (publicId) await cloudinary.uploader.destroy(publicId);
            }
            await Giveaway.findByIdAndDelete(req.params.id);
        }
        req.session.success = 'Sorteo eliminado correctamente.';
        res.redirect('/admin/sorteos');
    } catch (err) {
        req.session.error = `Error al eliminar: ${err.message}`;
        res.redirect('/admin/sorteos');
    }
});


// =============================================
// GESTIÓN DE CATEGORÍAS (ADMIN)
// =============================================
app.get('/admin/categorias', requireAdmin, async (req, res, next) => {
    try {
        const categories = await Category.find();
        res.render('admin/categorias', {
            pageTitle: 'Gestionar Categorías',
            categories,
            success: req.session.success,
            error: req.session.error
        });
        delete req.session.success;
        delete req.session.error;
    } catch (err) {
        next(err);
    }
});

app.post('/admin/categorias/add', requireAdmin, async (req, res, next) => {
    try {
        const { name } = req.body;
        if (!name) throw new Error('El nombre es obligatorio.');
        
        const existing = await Category.findOne({ name: name });
        if (existing) throw new Error('Esa categoría ya existe.');

        await new Category({ name }).save();
        req.session.success = 'Categoría creada con éxito.';
        res.redirect('/admin/categorias');
    } catch (err) {
        req.session.error = `Error: ${err.message}`;
        res.redirect('/admin/categorias');
    }
});

app.post('/admin/categorias/delete/:id', requireAdmin, async (req, res, next) => {
    try {
        const categoryId = req.params.id;
        // Revisar si algún producto usa esta categoría
        const productCount = await Product.countDocuments({ category: categoryId });
        if (productCount > 0) {
            throw new Error(`No se puede eliminar. ${productCount} producto(s) están usando esta categoría.`);
        }
        
        await Category.findByIdAndDelete(categoryId);
        req.session.success = 'Categoría eliminada.';
        res.redirect('/admin/categorias');
    } catch (err) {
        req.session.error = `Error: ${err.message}`;
        res.redirect('/admin/categorias');
    }
});

// =============================================
// GESTIÓN DE CONTENIDO DEL SITIO (ADMIN)
// =============================================
app.get('/admin/configuracion', requireAdmin, async (req, res, next) => {
    try {
        res.render('admin/configuracion', {
            pageTitle: 'Configuración del Sitio',
            success: req.session.success,
            error: req.session.error
        });
        delete req.session.success;
        delete req.session.error;
    } catch (err) {
        next(err);
    }
});

// Actualizar textos y WhatsApp
app.post('/admin/configuracion/update', requireAdmin, async (req, res, next) => {
    try {
        const { whatsappNumber, whatsappMessage, storeAddress, storeLat, storeLng, storeMapsUrl, motoboltMaxKm, instagramUrl, facebookUrl, tiktokUrl, aboutUsText } = req.body;
        
        await SiteConfig.findOneAndUpdate(
            { configKey: 'main_config' },
            {
            whatsappNumber: purify.sanitize(whatsappNumber),
            whatsappMessage: purify.sanitize(whatsappMessage),
            storeAddress: purify.sanitize(storeAddress || ''),
            storeLat: parseFloat(storeLat) || -25.28646,
            storeLng: parseFloat(storeLng) || -57.647,
            storeMapsUrl: purify.sanitize(storeMapsUrl || 'https://share.google/39F8jWwL96lFY65Th'),
            motoboltMaxKm: parseInt(motoboltMaxKm, 10) || 30,
            instagramUrl: purify.sanitize(instagramUrl || ''),
            facebookUrl: purify.sanitize(facebookUrl || ''),
            tiktokUrl: purify.sanitize(tiktokUrl || ''),
            aboutUsText: brandLib.cleanAbout(purify.sanitize(aboutUsText || '', { USE_PROFILES: { html: true } }))
        },
            { upsert: true, new: true } // Crea la config si no existe
        );
        
        req.session.success = 'Configuración guardada con éxito.';
        res.redirect('/admin/configuracion');
    } catch (err) {
        req.session.error = `Error: ${err.message}`;
        res.redirect('/admin/configuracion');
    }
});

app.post('/admin/configuracion/marca', requireAdmin, async (req, res) => {
    try {
        const names = Array.isArray(req.body.founderName) ? req.body.founderName : [req.body.founderName].filter(Boolean);
        const roles = Array.isArray(req.body.founderRole) ? req.body.founderRole : [req.body.founderRole];
        const bios = Array.isArray(req.body.founderBio) ? req.body.founderBio : [req.body.founderBio];
        const founders = [];
        names.forEach((name, index) => {
            const cleanName = purify.sanitize(String(name || '')).trim();
            if (!cleanName) return;
            founders.push({
                name: cleanName,
                role: purify.sanitize(String(roles[index] || '')).trim(),
                bio: purify.sanitize(String(bios[index] || '')).trim()
            });
        });
        await SiteConfig.findOneAndUpdate(
            { configKey: 'main_config' },
            {
                brandStory: purify.sanitize(req.body.brandStory || ''),
                clientsLabel: purify.sanitize(req.body.clientsLabel || 'Más de 1.000 clientes'),
                launchTitle: purify.sanitize(req.body.launchTitle || ''),
                launchText: purify.sanitize(req.body.launchText || ''),
                showLaunch: req.body.showLaunch === 'on',
                homeSeoTitle: purify.sanitize(req.body.homeSeoTitle || ''),
                homeSeoDescription: purify.sanitize(req.body.homeSeoDescription || ''),
                bankName: purify.sanitize(req.body.bankName || ''),
                bankAlias: purify.sanitize(req.body.bankAlias || ''),
                bankHolder: purify.sanitize(req.body.bankHolder || ''),
                bankNote: purify.sanitize(req.body.bankNote || ''),
                founders
            },
            { upsert: true }
        );
        req.session.success = 'Identidad de marca guardada.';
    } catch (err) {
        req.session.error = err.message;
    }
    res.redirect('/admin/configuracion');
});

// Actualizar el Logo
app.post('/admin/configuracion/logo', requireAdmin, upload.single('logo'), async (req, res, next) => {
    try {
        if (!req.file) throw new Error('No se seleccionó ningún archivo.');
        
        const config = await SiteConfig.findOne({ configKey: 'main_config' });

        // Borrar el logo anterior de Cloudinary si existe
        if (config.logoUrl) {
            const publicId = getPublicId(config.logoUrl);
            if (publicId) await cloudinary.uploader.destroy(publicId);
        }

        // Guardar el nuevo logo
        await SiteConfig.updateOne({ configKey: 'main_config' }, { logoUrl: req.file.path });
        
        req.session.success = 'Logo actualizado.';
        res.redirect('/admin/configuracion');
    } catch (err) {
        req.session.error = `Error: ${err.message}`;
        res.redirect('/admin/configuracion');
    }
});

// --- Añadir un nuevo Banner ---
app.post('/admin/configuracion/banner/add', requireAdmin, upload.single('bannerImage'), async (req, res, next) => {
    try {
        if (!req.file) throw new Error('No se seleccionó ningún archivo de imagen.');
        
        const config = await SiteConfig.findOne({ configKey: 'main_config' });
        if (!config) throw new Error('Configuración no encontrada.');

        // Añade la nueva URL de imagen al array de banners
        config.bannerImages.push(req.file.path);
        await config.save();
        
        req.session.success = 'Nuevo banner añadido con éxito.';
        res.redirect('/admin/configuracion');
    } catch (err) {
        req.session.error = `Error al añadir banner: ${err.message}`;
        res.redirect('/admin/configuracion');
    }
});

// --- Eliminar un Banner ---
app.post('/admin/configuracion/banner/delete', requireAdmin, async (req, res, next) => {
    try {
        const { bannerUrl } = req.body;
        if (!bannerUrl) throw new Error('No se especificó la URL del banner a eliminar.');

        // 1. Eliminar de Cloudinary
        const publicId = getPublicId(bannerUrl);
        if (publicId) {
            await cloudinary.uploader.destroy(publicId);
        }

        // 2. Eliminar de la base de datos (del array)
        await SiteConfig.updateOne(
            { configKey: 'main_config' },
            { $pull: { bannerImages: bannerUrl } }
        );
        
        req.session.success = 'Banner eliminado con éxito.';
        res.redirect('/admin/configuracion');
    } catch (err) {
        req.session.error = `Error al eliminar banner: ${err.message}`;
        res.redirect('/admin/configuracion');
    }
});

// =============================================
// GESTIÓN DE REGALOS (ADMIN - NUEVO)
// =============================================

// 1. Ver lista de regalos (pendientes y aprobados)
app.get('/admin/regalos', requireAdmin, async (req, res, next) => {
    try {
        // Obtenemos todos los regalos ordenados por fecha
        const gifts = await Gift.find().sort({ createdAt: -1 });
        
        res.render('admin/regalos', {
            pageTitle: 'Gestionar Regalos',
            gifts: gifts,
            success: req.session.success,
            error: req.session.error
        });
        delete req.session.success;
        delete req.session.error;
    } catch (err) {
        next(err);
    }
});

// 2. Aprobar un regalo (Generar Código)
// Cuando el admin confirma el pago, llama a esta ruta
app.post('/admin/regalos/approve/:id', requireAdmin, async (req, res, next) => {
    try {
        const gift = await Gift.findById(req.params.id);
        if (!gift) throw new Error('Regalo no encontrado');

        // Generar código aleatorio de Gift Card (Ej: FERUMI-X8Z2-99AA)
        const code = 'FERUMI-' + crypto.randomBytes(3).toString('hex').toUpperCase();

        gift.status = 'aprobado';
        gift.giftCardCode = code;
        await gift.save();

        req.session.success = `¡Regalo aprobado! Código generado: ${code}. El enlace del regalo ya es accesible.`;
        res.redirect('/admin/regalos');
    } catch (err) {
        req.session.error = `Error al aprobar: ${err.message}`;
        res.redirect('/admin/regalos');
    }
});

// 3. Verificar código de regalo (AJAX o Formulario desde el panel)
// Para que tú verifiques si el código que te dan ya se usó
app.post('/admin/regalos/verify', requireAdmin, async (req, res, next) => {
    try {
        const { code } = req.body;
        // Buscar código exacto (sin importar mayúsculas)
        const gift = await Gift.findOne({ giftCardCode: code.toUpperCase().trim() });

        if (!gift) {
            req.session.error = '❌ Código NO válido o no existe.';
        } else if (gift.isRedeemed) {
            req.session.error = `⚠️ Este código YA FUE USADO por ${gift.recipientName}.`;
        } else {
            // Si es válido y no usado, lo marcamos como usado (Canjeado)
            gift.isRedeemed = true;
            await gift.save();
            req.session.success = `✅ ¡Código VÁLIDO! Monto: ${formatPrice(gift.giftCardAmount)}. Se ha marcado como canjeado.`;
        }
        res.redirect('/admin/regalos');
    } catch (err) {
        req.session.error = `Error: ${err.message}`;
        res.redirect('/admin/regalos');
    }
});

// =============================================
// GESTIÓN DE SISTEMA B2B / ASOCIADAS (ADMIN) - UNIFICADO
// =============================================

// --- ÚNICA PANTALLA: Carga Asociadas, Productos y Pedidos ---
app.get('/admin/b2b', requireAdmin, async (req, res, next) => {
    try {
        const associates = await Associate.find().sort({ createdAt: -1 });
        const importProducts = await ImportProduct.find().populate('category').sort({ createdAt: -1 });
        const orders = await ImportOrder.find().populate('associate').sort({ createdAt: -1 });
        const categories = await Category.find();

        res.render('admin/b2b', {
            pageTitle: 'Centro Mayoristas B2B',
            associates,
            importProducts,
            orders,
            categories,
            success: req.session.success,
            error: req.session.error
        });
        delete req.session.success;
        delete req.session.error;
    } catch (err) {
        next(err);
    }
});

// --- POST: Aprobar/Rechazar Asociada ---
app.post('/admin/asociadas/status/:id', requireAdmin, async (req, res, next) => {
    try {
        const { status } = req.body;
        await Associate.findByIdAndUpdate(req.params.id, { status: status });
        req.session.success = `Estado de la asociada actualizado a: ${status}`;
        res.redirect('/admin/b2b'); // Volvemos al panel central
    } catch (err) {
        req.session.error = `Error al actualizar: ${err.message}`;
        res.redirect('/admin/b2b');
    }
});

// --- POST: Añadir Producto al Catálogo B2B ---
app.post('/admin/importaciones/productos/add', requireAdmin, upload.array('photos', 5), async (req, res, next) => {
    try {
        const { name, description, costPrice, wholesalePrice, minQuantity, category } = req.body;
        const newImportProduct = new ImportProduct({
            name: purify.sanitize(name),
            description: purify.sanitize(description, { USE_PROFILES: { html: true } }),
            costPrice: parseInt(costPrice.toString().replace(/\./g, '')) || 0,
            wholesalePrice: parseInt(wholesalePrice.toString().replace(/\./g, '')) || 0,
            minQuantity: parseInt(minQuantity) || 1,
            category: category ? category : null,
            photos: req.files ? req.files.map(f => f.path) : []
        });
        await newImportProduct.save();
        req.session.success = 'Producto añadido al catálogo mayorista.';
        res.redirect('/admin/b2b');
    } catch (err) {
        req.session.error = `Error al añadir producto: ${err.message}`;
        res.redirect('/admin/b2b');
    }
});

// --- POST: Actualizar Tracking del Pedido ---
app.post('/admin/importaciones/pedidos/status/:id', requireAdmin, async (req, res, next) => {
    try {
        const { shippingStatus, trackingNotes } = req.body;
        await ImportOrder.findByIdAndUpdate(req.params.id, { 
            shippingStatus: shippingStatus,
            trackingNotes: purify.sanitize(trackingNotes)
        });
        req.session.success = 'Estado del envío actualizado correctamente.';
        res.redirect('/admin/b2b');
    } catch (err) {
        req.session.error = `Error al actualizar: ${err.message}`;
        res.redirect('/admin/b2b');
    }
});



// =============================================
// GESTIÓN DE CAJA Y FINANZAS (ADMIN)
// =============================================

const shopCaja = require('./lib/orders');
const cajaReport = require('./lib/caja-report');

// Ver la caja del mes actual (Con filtros y cálculos históricos)
app.get('/admin/caja', requireAdmin, async (req, res, next) => {
    try {
        // 1. Manejo del Filtro de Meses y Años
        const queryMonth = parseInt(req.query.mes);
        const queryYear = parseInt(req.query.anio);

        const now = new Date();
        let targetDate = now;
        
        // Si mandaron mes y año, usamos ese (restando 1 al mes porque en JS enero es 0)
        if (queryMonth && queryYear) {
            targetDate = new Date(queryYear, queryMonth - 1, 1);
        }

        const startOfMonth = new Date(targetDate.getFullYear(), targetDate.getMonth(), 1);
        const endOfMonth = new Date(targetDate.getFullYear(), targetDate.getMonth() + 1, 0, 23, 59, 59);

        // 2. Obtener solo los meses/años donde existen registros en la Base de Datos
        const allTx = await Transaction.find().select('date');
        const availableMonthsMap = {};
        allTx.forEach(t => {
            const y = t.date.getFullYear();
            const m = t.date.getMonth() + 1;
            availableMonthsMap[`${y}-${m}`] = { year: y, month: m };
        });
        
        // Ordenados del más reciente al más antiguo
        const availableMonths = Object.values(availableMonthsMap).sort((a, b) => {
            if (a.year !== b.year) return b.year - a.year;
            return b.month - a.month;
        });

        // 3. Traer transacciones del mes
        const transactions = await Transaction.find({ date: { $gte: startOfMonth, $lte: endOfMonth } }).sort({ date: -1 });
        
        // 4. FIX DE LA FOTO: Agregamos 'photos' al SELECT para arreglar el error del "?"
        const products = await Product.find().select('name price costPrice stock hasVariants variants photos');

        let totalIngresos = 0;
        let totalCostosReposicion = 0;
        let totalReinversion = 0;
        let totalNando = 0;
        let totalMayu = 0;
        let totalEgresosExtra = 0;
        let totalCapitalMes = 0;

        transactions.forEach(t => {
            if (t.type === 'ingreso') {
                totalIngresos += t.amount;
                totalCostosReposicion += t.cost || 0;
                totalReinversion += t.reinvestment || 0;
                totalNando += t.profitNando || 0;
                totalMayu += t.profitMayu || 0;
            } else if (t.type === 'egreso') {
                totalEgresosExtra += t.amount;
                // Si es retiro, descuenta
                totalNando += t.profitNando || 0; 
                totalMayu += t.profitMayu || 0;
            } else if (t.type === 'capital') {
                totalCapitalMes += t.amount; // Suma el capital inyectado
            }
        });

        const gananciaNeta = totalIngresos - totalCostosReposicion - totalEgresosExtra;

        const nowPy = new Date();
        const { start: startOfTodayPy, end: endOfTodayPy } = shopCaja.paraguayDayBounds(nowPy);
        const ventasHoyTx = await Transaction.find({
            type: 'ingreso',
            date: { $gte: startOfTodayPy, $lt: endOfTodayPy }
        }).select('amount');
        const ventasHoy = ventasHoyTx.reduce((sum, t) => sum + (t.amount || 0), 0);

        // 5. CÁLCULO DE LA DEUDA HISTÓRICA ACUMULADA 
        // Sumamos TODA la historia hasta fin del mes seleccionado para saber cuánto se les debe
        const lifetimeTx = await Transaction.find({ date: { $lte: endOfMonth } });
        let deudaTotalNando = 0;
        let deudaTotalMayu = 0;
        lifetimeTx.forEach(t => {
            deudaTotalNando += t.profitNando || 0;
            deudaTotalMayu += t.profitMayu || 0;
        });

        res.render('admin/caja', {
            pageTitle: 'Caja y Finanzas',
            transactions,
            products,
            availableMonths, // Enviamos los meses válidos a la vista
            currentFilter: { mes: targetDate.getMonth() + 1, anio: targetDate.getFullYear() },
            stats: { 
                totalIngresos, 
                totalCostosReposicion, 
                totalReinversion, 
                totalNando, 
                totalMayu, 
                totalEgresosExtra, 
                totalCapitalMes,
                gananciaNeta,
                deudaTotalNando,
                deudaTotalMayu
            },
            mesActual: targetDate.toLocaleString('es-PY', { month: 'long', year: 'numeric' }).toUpperCase(),
            ventasHoy,
            ventasHoyFecha: shopCaja.formatParaguayDate(nowPy),
            ventasHoyHora: shopCaja.formatParaguayTime(nowPy),
            formatPyDateTime: shopCaja.formatParaguayDateTime,
            success: req.session.success,
            error: req.session.error
        });
        delete req.session.success;
        delete req.session.error;
    } catch (err) {
        next(err);
    }
});


// =============================================
// NUEVO: Ruta Especial para el Reporte PDF
// =============================================
app.get('/admin/caja/reporte', requireAdmin, async (req, res, next) => {
    try {
        const queryMonth = parseInt(req.query.mes);
        const queryYear = parseInt(req.query.anio);

        let targetDate = new Date();
        if (queryMonth && queryYear) {
            targetDate = new Date(queryYear, queryMonth - 1, 1);
        }

        const startOfMonth = new Date(targetDate.getFullYear(), targetDate.getMonth(), 1);
        const endOfMonth = new Date(targetDate.getFullYear(), targetDate.getMonth() + 1, 0, 23, 59, 59);

        // Traemos todas las transacciones del mes ordenadas por fecha (de más antigua a más nueva para el reporte)
        const transactions = await Transaction.find({ date: { $gte: startOfMonth, $lte: endOfMonth } }).sort({ date: 1, _id: 1 });

        const report = cajaReport.buildCajaReport({
            transactions,
            year: targetDate.getFullYear(),
            month: targetDate.getMonth() + 1,
            address: shopCaja.storeFromConfig(res.locals.siteConfig).address
        });
        const pdf = await cajaReport.renderCajaReport(report);
        res.set({
            'Content-Type': 'application/pdf',
            'Content-Disposition': `inline; filename="${report.filename}"`,
            'Cache-Control': 'private, no-store'
        });
        res.send(pdf);
    } catch (err) {
        next(err);
    }
});

// =============================================
// NUEVO: Registrar inyección de Capital
// =============================================
app.post('/admin/caja/capital', requireAdmin, async (req, res, next) => {
    try {
        const { description, amount } = req.body;
        const newTx = new Transaction({
            type: 'capital',
            description: purify.sanitize(description),
            amount: parseInt(amount.toString().replace(/\./g, '')),
            cost: 0, reinvestment: 0, profitNando: 0, profitMayu: 0
        });
        await newTx.save();
        req.session.success = 'Capital registrado correctamente.';
        res.redirect('/admin/caja');
    } catch (err) {
        req.session.error = `Error al inyectar capital: ${err.message}`;
        res.redirect('/admin/caja');
    }
});



// Registrar un Retiro de Socio (Egreso que descuenta de su ganancia)
app.post('/admin/caja/retiro', requireAdmin, async (req, res, next) => {
    try {
        const { socio, amount } = req.body;
        const montoRetiro = parseInt(amount.toString().replace(/\./g, ''));

        const newTx = new Transaction({
            type: 'egreso',
            description: `Retiro de fondos: ${socio}`,
            amount: montoRetiro,
            cost: 0,
            reinvestment: 0,
            profitNando: socio === 'Nando' ? -montoRetiro : 0,
            profitMayu: socio === 'Mayu' ? -montoRetiro : 0
        });

        await newTx.save();
        req.session.success = `Retiro de ${socio} registrado correctamente.`;
        res.redirect('/admin/caja');
    } catch (err) {
        req.session.error = `Error al registrar retiro: ${err.message}`;
        res.redirect('/admin/caja');
    }
});

// Registrar un Gasto (Egreso)
app.post('/admin/caja/gasto', requireAdmin, async (req, res, next) => {
    try {
        // --- BLOQUEO ANTI DOBLE CLIC (GASTOS) ---
        const lastExpTime = req.session.lastExpTime || 0;
        const nowTime = Date.now();
        if (nowTime - lastExpTime < 3000) return res.redirect('/admin/caja');
        req.session.lastExpTime = nowTime;
        // ---------------------------------------

        const { description, amount } = req.body;
        const newTx = new Transaction({
            type: 'egreso',
            description: purify.sanitize(description),
            amount: parseInt(amount.toString().replace(/\./g, ''))
        });
        await newTx.save();
        req.session.success = 'Gasto registrado correctamente.';
        res.redirect('/admin/caja');
    } catch (err) {
        req.session.error = `Error al registrar gasto: ${err.message}`;
        res.redirect('/admin/caja');
    }
});

// Registrar una Venta Manual (Ingreso)
// Registrar una Venta Manual (Ingreso)
// Registrar una Venta Manual (Ingreso) - VERSIÓN ULTRA MEJORADA
// Registrar una Venta Manual (Ingreso)
// Registrar una Venta Manual (Ingreso) - VERSI N ULTRA MEJORADA
// Registrar una Venta Manual (Ingreso) - VERSI N ULTRA MEJORADA
app.post('/admin/caja/venta', requireAdmin, async (req, res, next) => {
    try {
        const lastTxTime = req.session.lastSaleTime || 0;
        const nowTime = Date.now();
        if (nowTime - lastTxTime < 3000) return res.redirect('/admin/caja');
        req.session.lastSaleTime = nowTime;

        const { customerName, customerPhone, locationCoords } = req.body;
        const items = shopCaja.parseCajaSaleItems(req.body);
        if (!items.length) throw new Error('Seleccioná al menos un producto.');

        const productIds = [...new Set(items.map((item) => item.productId))];
        const products = await Product.find({ _id: { $in: productIds } });
        const productMap = new Map(products.map((p) => [String(p._id), p]));

        const lines = [];
        let totalAmount = 0;
        let costoReposicion = 0;

        for (const item of items) {
            const product = productMap.get(item.productId);
            if (!product) throw new Error('Producto no encontrado.');
            const lineTotal = item.sellPrice * item.quantity;
            totalAmount += lineTotal;
            costoReposicion += (product.costPrice || 0) * item.quantity;
            lines.push({
                name: product.name,
                quantity: item.quantity,
                variantName: item.variantName,
                sellPrice: item.sellPrice
            });
            shopCaja.applyManualSaleStock(product, item.quantity, item.variantName);
        }

        const split = shopCaja.cajaSplit(totalAmount, costoReposicion);
        const desc = shopCaja.buildCajaSaleDescription(lines);

        const newTx = new Transaction({
            type: 'ingreso',
            description: desc,
            amount: totalAmount,
            cost: split.cost,
            reinvestment: split.reinvestment,
            profitNando: split.profitNando,
            profitMayu: split.profitMayu,
            customerName: customerName || 'Cliente Local',
            customerPhone: customerPhone || '',
            locationCoords: locationCoords || ''
        });
        await newTx.save();
        await Promise.all(products.map((p) => p.save()));

        req.session.success = items.length > 1
            ? `Venta de ${items.length} productos registrada con éxito.`
            : 'Venta registrada con éxito.';
        res.redirect('/admin/caja');

    } catch (err) {
        req.session.error = `Error al registrar venta: ${err.message}`;
        res.redirect('/admin/caja');
    }
});
// Eliminar Transacción
app.post('/admin/caja/delete/:id', requireAdmin, async (req, res, next) => {
    try {
        const deliveryLink = await require('./lib/delivery/guard').transactionLink(req.params.id);
        if (deliveryLink) {
            req.session.error = deliveryLink.message;
            return res.redirect('/admin/caja');
        }
        await Transaction.findByIdAndDelete(req.params.id);
        req.session.success = 'Registro eliminado de la caja.';
        res.redirect('/admin/caja');
    } catch (err) {
        req.session.error = `Error: ${err.message}`;
        res.redirect('/admin/caja');
    }
});



// =============================================
// NUEVO: RUTA PÚBLICA PARA EL CÓDIGO QR (DELIVERY)
// =============================================
app.get('/pedido/:id', async (req, res, next) => {
    try {
        const shop = require('./lib/orders');
        const rawId = String(req.params.id || '').trim();
        const validObjectId = mongoose.Types.ObjectId.isValid(rawId) && String(new mongoose.Types.ObjectId(rawId)) === rawId;

        if (validObjectId) {
            const transaccion = await Transaction.findById(rawId);
            if (transaccion) {
                let lat = '';
                let lng = '';
                if (transaccion.locationCoords) {
                    const coords = transaccion.locationCoords.split(',');
                    if (coords.length === 2) {
                        lat = coords[0].trim();
                        lng = coords[1].trim();
                    }
                }
                let phone = transaccion.customerPhone || '';
                phone = phone.replace(/\D/g, '');
                if (phone.startsWith('09')) {
                    phone = '595' + phone.substring(1);
                }
                return res.render('public/detalle-delivery', {
                    pageTitle: 'Detalle para Delivery',
                    pedido: {
                        id: transaccion._id,
                        cliente: transaccion.customerName || 'Cliente',
                        telefonoOriginal: transaccion.customerPhone || 'No especificado',
                        telefonoWa: phone,
                        items: [{ nombre: transaccion.description, precio: transaccion.amount }],
                        total: transaccion.amount,
                        lat,
                        lng,
                        fecha: transaccion.date,
                        address: '',
                        housePhotoUrl: '',
                        city: '',
                        paymentNote: 'Ya está pagado. No cobrar.',
                        paid: true
                    }
                });
            }
        }

        const orderQuery = {
            deletedAt: { $exists: false },
            $or: [
                { ticketCode: rawId.toUpperCase() },
                { orderNumber: rawId.toUpperCase() }
            ]
        };
        if (validObjectId) orderQuery.$or.push({ _id: rawId });
        const webOrder = await WebOrder.findOne(orderQuery);
        if (!webOrder) {
            return res.status(404).render('public/error', { pageTitle: 'Pedido', message: 'Pedido no encontrado.' });
        }

        res.render('public/detalle-delivery', {
            pageTitle: 'Detalle para Delivery',
            pedido: shop.deliveryPedidoFromWebOrder(webOrder)
        });
    } catch (err) {
        next(err);
    }
});



// =============================================
// COLA DE IMPRESIÓN PARA DELIVERY (APP TÉRMICA)
// URL Secreta: ferumi.shop/logistica/despacho/termica/pendientes
// =============================================

const shopPrint = require('./lib/orders');

// 1. Mostrar el ticket más antiguo sin imprimir (pedidos web primero, luego caja)
app.get('/logistica/despacho/termica/pendientes', async (req, res, next) => {
    try {
        const webOrder = await WebOrder.findOne({
            isPrinted: { $ne: true },
            deletedAt: { $exists: false },
            fulfillmentStatus: { $nin: ['cancelado', 'devuelto'] },
            $or: [
                { paymentStatus: 'pagado' },
                { paymentMethod: 'efectivo_retiro' }
            ]
        }).sort({ createdAt: 1 });

        if (webOrder) {
            return res.render('public/cola-impresion', {
                pedido: shopPrint.thermalPedidoFromWebOrder(webOrder)
            });
        }

        const transaccion = await Transaction.findOne({
            type: 'ingreso',
            isPrinted: false
        }).sort({ date: 1 });

        if (!transaccion) {
            return res.render('public/cola-impresion', { pedido: null });
        }

        res.render('public/cola-impresion', {
            pedido: shopPrint.thermalPedidoFromTransaction(transaccion)
        });
    } catch (err) {
        next(err);
    }
});

// 2. Marcar como impreso y saltar al siguiente automáticamente
app.post('/logistica/despacho/termica/marcar-impreso/:id', async (req, res, next) => {
    try {
        const web = await WebOrder.findById(req.params.id);
        if (web) {
            web.isPrinted = true;
            await web.save();
        } else {
            await Transaction.findByIdAndUpdate(req.params.id, { isPrinted: true });
        }
        res.redirect('/logistica/despacho/termica/pendientes');
    } catch (err) {
        next(err);
    }
});


// =============================================
// SITEMAP AUTOMÁTICO (Para Google Search Console)
// =============================================
app.get('/sitemap.xml', async (req, res, next) => {
    try {
        // Obtenemos todos los productos activos
        const products = await Product.find({ isForSale: true }).select('_id updatedAt');
        
        // Tu dominio principal
        const baseUrl = 'https://ferumi.shop'; 

        // Empezamos a armar el XML
        let xml = `<?xml version="1.0" encoding="UTF-8"?>\n`;
        xml += `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n`;
        
        // 1. Páginas Principales (Estáticas)
        const staticPages = [
            { url: '', priority: '1.0' },
            { url: '/tienda', priority: '0.9' },
            { url: '/promociones', priority: '0.8' },
            { url: '/checkout', priority: '0.5' },
            { url: '/tracking', priority: '0.7' },
            { url: '/regalos/crear', priority: '0.8' },
            { url: '/sobre-nosotros', priority: '0.8' },
            { url: '/contacto', priority: '0.8' },
            { url: '/terminos', priority: '0.5' },
            { url: '/privacidad', priority: '0.5' },
            { url: '/eliminacion-de-datos', priority: '0.4' }
        ];

        staticPages.forEach(page => {
            xml += `  <url>\n`;
            xml += `    <loc>${baseUrl}${page.url}</loc>\n`;
            xml += `    <changefreq>weekly</changefreq>\n`;
            xml += `    <priority>${page.priority}</priority>\n`;
            xml += `  </url>\n`;
        });

        // 2. Páginas de Productos (Dinámicas)
        products.forEach(product => {
            // Usamos la fecha de la última modificación si existe, si no, la fecha actual
            const lastMod = product.updatedAt ? product.updatedAt.toISOString() : new Date().toISOString();
            
            xml += `  <url>\n`;
            xml += `    <loc>${baseUrl}/producto/${product._id}</loc>\n`;
            xml += `    <lastmod>${lastMod}</lastmod>\n`;
            xml += `    <changefreq>daily</changefreq>\n`;
            xml += `    <priority>0.8</priority>\n`;
            xml += `  </url>\n`;
        });

        xml += `</urlset>`;

        // Le decimos al navegador/Google que este archivo es un XML
        res.header('Content-Type', 'application/xml');
        res.send(xml);

    } catch (err) {
        console.error("Error generando sitemap:", err);
        next(err);
    }
});


// =============================================
// MANEJADORES DE ERROR Y ARRANQUE
// =============================================

require('./routes/catalog')(app, {
    Promotion,
    Product,
    requireAdmin,
    upload
});

require('./routes/wa-admin')(app, {
    AdminUser,
    Product,
    WebOrder,
    SiteConfig,
    requireAdmin
});

require('./routes/whatsapp')(app, {
    WebOrder,
    Product,
    Transaction,
    SiteConfig,
    Gift,
    cloudinary,
    applyPaidOrder: (order, info) => registerEcommerce.applyPaidOrder({
        WebOrder, Product, Transaction, SiteConfig, Gift,
        onOrderPaid: (paidOrder) => require('./lib/wa-agent').notifyPaid(paidOrder)
    }, order, info)
});

require('./routes/drop001')(app, { requireAdmin, upload });

require('./routes/delivery')(app, { Product, Transaction, SiteConfig, upload });

// Manejador de error 404 (Página no encontrada)
app.use((req, res, next) => {
    res.status(404).render('public/error', { 
        pageTitle: 'Error 404',
        message: 'La página que buscas no fue encontrada.' 
    });
});

// Manejador de error 500 (Error general)
app.use((err, req, res, next) => {
  console.error("❌ ERROR CAPTURADO:", err.stack);
  const status = err.status || 500;
  const message = err.message || 'Ocurrió un error inesperado en el servidor.';
  
  // Distinguir entre error de admin y error público
  if (req.path.startsWith('/admin')) {
      res.status(status).render('admin/error', { message, pageTitle: 'Error' });
  } else {
      res.status(status).render('public/error', { pageTitle: 'Error', message });
  }
});

// Iniciar el servidor
app.listen(PORT, () => {
    console.log(`🚀 Servidor FERUMI corriendo en ${process.env.BASE_URL}`);
    const waLib = require('./lib/whatsapp');
    const waCfg = waLib.config();
    const diCfg = require('./lib/deepinfra').config();
    console.log(waCfg.ok
        ? '✅ Agente WhatsApp listo (webhook /api/whatsapp/webhook)'
        : 'ℹ️ Agente WhatsApp en espera: faltan WHATSAPP_TOKEN y WHATSAPP_PHONE_NUMBER_ID');
    waLib.logAccountStatus().catch((err) => console.error('[whatsapp] diagnóstico', err.message));
    console.log(diCfg.ok
        ? `✅ DeepInfra listo (${diCfg.model})`
        : 'ℹ️ DeepInfra en espera: falta DEEPINFRA_API_KEY');
    const gemmaCfg = require('./lib/gemma').config();
    const videoCfg = require('./lib/video-bot').botConfig();
    console.log(gemmaCfg.ok
        ? `✅ Gemma listo (${gemmaCfg.model}, ${gemmaCfg.keyCount} key${gemmaCfg.keyCount === 1 ? '' : 's'})`
        : 'ℹ️ Gemma en espera: falta GEMINI_API_KEY (shorts de productos)');
    console.log(videoCfg.ok
        ? `✅ VPS ferumishopvideos: ${videoCfg.urls.join(', ')}`
        : 'ℹ️ VPS ferumishopvideos en espera: falta VIDEO_BOT_URL');
    require('./lib/video-bot').startScheduler({ Product, SiteConfig });
    require('./lib/google-merchant').startScheduler({ Product, Promotion, SiteConfig });
    require('./lib/wa-control/scheduler').start().catch((err) => console.error('[wa-control] scheduler', err.message));
    
    // --- Script para crear el admin por primera vez ---
    const createAdmin = async () => {
        try {
            const adminCount = await AdminUser.countDocuments();
            if (adminCount === 0) {
                const email = 'admin@ferumi.com'; // Correo actualizado
                const password = 'admin123456'; // Contraseña temporal
                
                await new AdminUser({ email, password }).save();
                
                console.log('==================================================');
                console.log('       CUENTA DE ADMINISTRADOR CREADA       ');
                console.log(` Email: ${email}`);
                console.log(` Pass:  ${password}`);
                console.log('==================================================');
                console.log('¡IMPORTANTE! Cambia esta contraseña después de tu primer login.');
            }
        } catch (err) {
            console.error('Error al crear cuenta de admin:', err.message);
        }
    };
    createAdmin();
    // --- Fin del script de admin ---
});