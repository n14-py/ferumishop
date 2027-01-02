'use strict';

const crypto = require('crypto');
const promotionsLib = require('./promotions');
const productForm = require('./product-form');

const CONTENT_LANGUAGE = 'es';
const FEED_LABEL = 'PY';
const COUNTRY = 'PY';
const CURRENCY = 'PYG';
const DEFAULT_SOURCE_NAME = 'FERUMI API';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const MERCHANT_SCOPE = 'https://www.googleapis.com/auth/content';
const DATASOURCES_BASE = 'https://merchantapi.googleapis.com/datasources/v1';
const PRODUCTS_BASE = 'https://merchantapi.googleapis.com/products/v1';

let cachedToken = { value: '', expiresAt: 0 };

function shopBase() {
    const raw = String(process.env.BASE_URL || '').replace(/\/$/, '');
    if (!raw || /localhost|127\.0\.0\.1/i.test(raw)) return 'https://www.ferumi.shop';
    return raw;
}

function xmlEscape(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&apos;');
}

function plainText(value, max = 5000) {
    return String(value || '')
        .replace(/<[^>]*>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, max);
}

function moneyGs(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return 0;
    return Math.max(0, Math.round(number));
}

function amountMicros(value) {
    return String(moneyGs(value) * 1_000_000);
}

function xmlPrice(value) {
    return `${moneyGs(value)} ${CURRENCY}`;
}

function stockOf(product) {
    if (product?.hasVariants && Array.isArray(product.variants) && product.variants.length) {
        return product.variants.reduce((sum, variant) => sum + (Number(variant.stock) || 0), 0);
    }
    return Number(product?.stock) || 0;
}

function availabilityOf(product) {
    if (!product || product.status === 'agotado' || product.status === 'oculto') return 'out_of_stock';
    return stockOf(product) > 0 ? 'in_stock' : 'out_of_stock';
}

function offerIdOf(product) {
    const sku = String(product?.sku || '').trim();
    if (sku) return sku.slice(0, 50);
    return String(product?._id || product?.id || '').slice(0, 50);
}

function productLink(product, baseUrl = shopBase()) {
    const slug = String(product?.slug || '').trim();
    const key = slug || String(product?._id || product?.id || '');
    return `${baseUrl}/producto/${encodeURIComponent(key)}`;
}

function photosOf(product) {
    return (product?.photos || []).map((url) => String(url || '').trim()).filter(Boolean);
}

function googleCategory(product) {
    const category = String(product?.category?.name || product?.category || '').toLowerCase();
    const haystack = `${category} ${product?.name || ''} ${product?.commercialTitle || ''} ${product?.subcategory || ''}`.toLowerCase();
    if (/pegamento|adhesivo|glue/.test(haystack)) return '7256';
    if (/uña|press[\s-]?on|manicur/.test(haystack)) return '4218';
    if (/acn[eé]/.test(haystack)) return '481';
    if (/cuidado/.test(category)) return '567';
    if (/pestañ/.test(haystack)) return '2761';
    return '473';
}

function skipReason(product) {
    if (!product) return 'producto vacío';
    if (product.status === 'oculto' || product.isForSale === false) return 'oculto o no está a la venta';
    if (!offerIdOf(product)) return 'sin identificador';
    if (!plainText(product.commercialTitle || product.name, 150)) return 'sin título';
    if (!photosOf(product).length) return 'sin foto';
    if (moneyGs(product.price) <= 0) return 'sin precio';
    return '';
}

function mapProduct(product, promotions = [], options = {}) {
    const reason = skipReason(product);
    if (reason) return { ok: false, reason, product };

    const baseUrl = options.baseUrl || shopBase();
    const pricing = promotionsLib.effectivePrice(product, promotions, options.now);
    const photos = photosOf(product);
    const title = plainText(product.commercialTitle || product.name, 150);
    const description = plainText(
        product.shortDescription || product.seoDescription || product.description || product.subtitle || title,
        5000
    ) || title;
    const offerId = offerIdOf(product);
    const brand = plainText(product.brand || 'FERUMI', 70) || 'FERUMI';
    const categoryName = plainText(product.category?.name || product.subcategory || 'Belleza', 750);
    const availability = availabilityOf(product);
    const videos = (product.videos || []).map((video) => String(video?.url || video || '').trim()).filter(Boolean);

    const item = {
        offerId,
        contentLanguage: CONTENT_LANGUAGE,
        feedLabel: FEED_LABEL,
        title,
        description,
        link: productLink(product, baseUrl),
        imageLink: photos[0],
        additionalImageLinks: photos.slice(1, 11),
        videoLinks: videos.slice(0, 10),
        availability,
        condition: 'new',
        brand,
        identifierExists: false,
        mpn: String(product.sku || '').trim().slice(0, 70),
        price: moneyGs(product.price),
        salePrice: pricing.onPromo ? pricing.price : null,
        googleProductCategory: googleCategory(product),
        productType: categoryName,
        versionNumber: String(new Date(product.updatedAt || Date.now()).getTime())
    };
    return { ok: true, item, product };
}

function catalogFrom(products, promotions = [], options = {}) {
    const items = [];
    const skipped = [];
    for (const product of products || []) {
        const mapped = mapProduct(product, promotions, options);
        if (mapped.ok) items.push(mapped.item);
        else skipped.push({
            id: String(product?._id || ''),
            name: product?.name || '',
            reason: mapped.reason
        });
    }
    return { items, skipped };
}

function merchantInput(item) {
    const attributes = {
        title: item.title,
        description: item.description,
        link: item.link,
        imageLink: item.imageLink,
        availability: item.availability === 'in_stock' ? 'IN_STOCK' : 'OUT_OF_STOCK',
        condition: 'NEW',
        brand: item.brand,
        identifierExists: false,
        googleProductCategory: item.googleProductCategory,
        productTypes: item.productType ? [item.productType] : [],
        price: {
            amountMicros: amountMicros(item.price),
            currencyCode: CURRENCY
        }
    };
    if (item.additionalImageLinks.length) attributes.additionalImageLinks = item.additionalImageLinks;
    if (item.videoLinks.length) attributes.videoLinks = item.videoLinks;
    if (item.mpn) attributes.mpn = item.mpn;
    if (item.salePrice) {
        attributes.salePrice = {
            amountMicros: amountMicros(item.salePrice),
            currencyCode: CURRENCY
        };
    }
    return {
        offerId: item.offerId,
        contentLanguage: item.contentLanguage,
        feedLabel: item.feedLabel,
        versionNumber: item.versionNumber,
        productAttributes: attributes
    };
}

function jsonFeed(catalog, options = {}) {
    const items = catalog.items || [];
    return {
        success: true,
        shop: options.baseUrl || shopBase(),
        contentLanguage: CONTENT_LANGUAGE,
        feedLabel: FEED_LABEL,
        country: COUNTRY,
        currency: CURRENCY,
        count: items.length,
        skipped: catalog.skipped || [],
        products: items.map((item) => merchantInput(item))
    };
}

function xmlTag(name, value) {
    if (value == null || value === '') return '';
    return `      <${name}>${xmlEscape(value)}</${name}>\n`;
}

function xmlFeed(catalog, options = {}) {
    const baseUrl = options.baseUrl || shopBase();
    const items = catalog.items || [];
    let xml = '<?xml version="1.0" encoding="UTF-8"?>\n';
    xml += '<rss version="2.0" xmlns:g="http://base.google.com/ns/1.0">\n';
    xml += '  <channel>\n';
    xml += '    <title>FERUMI</title>\n';
    xml += `    <link>${xmlEscape(baseUrl)}</link>\n`;
    xml += '    <description>Catálogo de productos FERUMI para Google Merchant Center</description>\n';
    for (const item of items) {
        xml += '    <item>\n';
        xml += xmlTag('g:id', item.offerId);
        xml += xmlTag('title', item.title);
        xml += xmlTag('description', item.description);
        xml += xmlTag('link', item.link);
        xml += xmlTag('g:image_link', item.imageLink);
        for (const image of item.additionalImageLinks) xml += xmlTag('g:additional_image_link', image);
        for (const video of item.videoLinks) xml += xmlTag('g:video_link', video);
        xml += xmlTag('g:availability', item.availability);
        xml += xmlTag('g:condition', item.condition);
        xml += xmlTag('g:price', xmlPrice(item.price));
        if (item.salePrice) xml += xmlTag('g:sale_price', xmlPrice(item.salePrice));
        xml += xmlTag('g:brand', item.brand);
        xml += xmlTag('g:identifier_exists', 'no');
        if (item.mpn) xml += xmlTag('g:mpn', item.mpn);
        xml += xmlTag('g:google_product_category', item.googleProductCategory);
        xml += xmlTag('g:product_type', item.productType);
        xml += '    </item>\n';
    }
    xml += '  </channel>\n';
    xml += '</rss>\n';
    return xml;
}

function parseServiceAccount(raw = process.env.GOOGLE_MERCHANT_SERVICE_ACCOUNT_JSON || process.env.GOOGLE_SERVICE_ACCOUNT_JSON) {
    const text = String(raw || '').trim();
    if (!text) return null;
    try {
        const parsed = JSON.parse(text);
        if (!parsed.client_email || !parsed.private_key) return null;
        return parsed;
    } catch (err) {
        return null;
    }
}

function merchantConfig(siteConfig = {}) {
    const accountId = String(process.env.GOOGLE_MERCHANT_ID || siteConfig.googleMerchantId || '').replace(/\D/g, '');
    const dataSource = String(process.env.GOOGLE_MERCHANT_DATA_SOURCE || siteConfig.googleMerchantDataSource || '').trim();
    const displayName = String(siteConfig.googleMerchantSourceName || DEFAULT_SOURCE_NAME).trim() || DEFAULT_SOURCE_NAME;
    const serviceAccount = parseServiceAccount();
    return {
        accountId,
        dataSource,
        displayName,
        serviceAccount,
        ready: Boolean(accountId && serviceAccount)
    };
}

function base64url(input) {
    return Buffer.from(input).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

async function getAccessToken(serviceAccount = parseServiceAccount()) {
    if (!serviceAccount) throw new Error('Falta GOOGLE_MERCHANT_SERVICE_ACCOUNT_JSON.');
    if (cachedToken.value && cachedToken.expiresAt > Date.now() + 60_000) return cachedToken.value;

    const now = Math.floor(Date.now() / 1000);
    const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const claim = base64url(JSON.stringify({
        iss: serviceAccount.client_email,
        scope: MERCHANT_SCOPE,
        aud: TOKEN_URL,
        iat: now,
        exp: now + 3600
    }));
    const signer = crypto.createSign('RSA-SHA256');
    signer.update(`${header}.${claim}`);
    const signature = signer.sign(serviceAccount.private_key, 'base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    const assertion = `${header}.${claim}.${signature}`;

    const response = await fetch(TOKEN_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
            grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
            assertion
        })
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok || !payload.access_token) {
        throw new Error(payload.error_description || payload.error || 'No se pudo autenticar con Google Merchant.');
    }
    cachedToken = {
        value: payload.access_token,
        expiresAt: Date.now() + (Number(payload.expires_in) || 3600) * 1000
    };
    return cachedToken.value;
}

async function merchantFetch(url, { method = 'GET', body, token } = {}) {
    const accessToken = token || await getAccessToken();
    const response = await fetch(url, {
        method,
        headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json'
        },
        body: body ? JSON.stringify(body) : undefined
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
        const message = payload.error?.message || payload.message || `Merchant API ${response.status}`;
        const error = new Error(message);
        error.status = response.status;
        error.payload = payload;
        throw error;
    }
    return payload;
}

function dataSourceName(accountId, dataSource) {
    const value = String(dataSource || '').trim();
    if (!value) return '';
    if (value.startsWith('accounts/')) return value;
    return `accounts/${accountId}/dataSources/${value.replace(/\D/g, '')}`;
}

async function listDataSources(accountId, token) {
    const payload = await merchantFetch(`${DATASOURCES_BASE}/accounts/${accountId}/dataSources`, { token });
    return payload.dataSources || [];
}

async function ensureDataSource({ accountId, dataSource, displayName, token }) {
    const wanted = dataSourceName(accountId, dataSource);
    const sources = await listDataSources(accountId, token);
    if (wanted) {
        const found = sources.find((source) => source.name === wanted || String(source.dataSourceId) === String(dataSource).replace(/\D/g, ''));
        if (found) return found;
    }
    const named = sources.find((source) => source.displayName === displayName && source.input === 'API');
    if (named) return named;

    return merchantFetch(`${DATASOURCES_BASE}/accounts/${accountId}/dataSources`, {
        method: 'POST',
        token,
        body: {
            displayName,
            primaryProductDataSource: {
                countries: [COUNTRY]
            }
        }
    });
}

async function insertProduct({ accountId, dataSource, item, token }) {
    const url = `${PRODUCTS_BASE}/accounts/${accountId}/productInputs:insert?dataSource=${encodeURIComponent(dataSource)}`;
    return merchantFetch(url, {
        method: 'POST',
        token,
        body: merchantInput(item)
    });
}

async function syncCatalog({ products, promotions, siteConfig }) {
    const config = merchantConfig(siteConfig);
    if (!config.ready) {
        throw new Error('Faltan GOOGLE_MERCHANT_ID y GOOGLE_MERCHANT_SERVICE_ACCOUNT_JSON para enviar productos por la API.');
    }
    const token = await getAccessToken(config.serviceAccount);
    const source = await ensureDataSource({
        accountId: config.accountId,
        dataSource: config.dataSource,
        displayName: config.displayName,
        token
    });
    const catalog = catalogFrom(products, promotions);
    const results = [];
    for (const item of catalog.items) {
        try {
            const inserted = await insertProduct({
                accountId: config.accountId,
                dataSource: source.name,
                item,
                token
            });
            results.push({ offerId: item.offerId, ok: true, name: inserted.name || '' });
        } catch (err) {
            results.push({ offerId: item.offerId, ok: false, error: err.message });
        }
    }
    return {
        dataSource: source.name,
        displayName: source.displayName || config.displayName,
        uploaded: results.filter((row) => row.ok).length,
        failed: results.filter((row) => !row.ok).length,
        skipped: catalog.skipped,
        results
    };
}

async function loadCatalog({ Product, Promotion }) {
    const [products, promotions] = await Promise.all([
        Product.find(productForm.publicFilter()).populate('category').lean(),
        Promotion.find({ active: true }).lean()
    ]);
    return catalogFrom(products, promotionsLib.liveList(promotions));
}

function startScheduler({ Product, Promotion, SiteConfig }) {
    const hours = Number(process.env.GOOGLE_MERCHANT_SYNC_HOURS || 24);
    if (!Number.isFinite(hours) || hours <= 0) return;
    const tick = async () => {
        try {
            const siteConfig = SiteConfig ? await SiteConfig.findOne({ configKey: 'main_config' }).lean() : {};
            if (!merchantConfig(siteConfig || {}).ready) return;
            const [products, promotions] = await Promise.all([
                Product.find(productForm.publicFilter()).populate('category').lean(),
                Promotion.find({ active: true }).lean()
            ]);
            const result = await syncCatalog({ products, promotions, siteConfig });
            console.log(`[google-merchant] sync ${result.uploaded} ok, ${result.failed} error`);
        } catch (err) {
            console.error('[google-merchant] sync', err.message);
        }
    };
    setTimeout(tick, 20_000);
    setInterval(tick, hours * 60 * 60 * 1000);
}

module.exports = {
    CONTENT_LANGUAGE,
    FEED_LABEL,
    COUNTRY,
    CURRENCY,
    DEFAULT_SOURCE_NAME,
    shopBase,
    xmlEscape,
    plainText,
    stockOf,
    availabilityOf,
    offerIdOf,
    googleCategory,
    skipReason,
    mapProduct,
    catalogFrom,
    merchantInput,
    jsonFeed,
    xmlFeed,
    merchantConfig,
    parseServiceAccount,
    ensureDataSource,
    syncCatalog,
    loadCatalog,
    startScheduler
};
