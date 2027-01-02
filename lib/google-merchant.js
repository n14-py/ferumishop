'use strict';

const promotionsLib = require('./promotions');
const productForm = require('./product-form');

const CONTENT_LANGUAGE = 'es';
const FEED_LABEL = 'PY';
const COUNTRY = 'PY';
const CURRENCY = 'PYG';

function shopBase() {
    const raw = String(process.env.BASE_URL || '').replace(/\/$/, '');
    if (!raw || /localhost|127\.0\.0\.1/i.test(raw)) return 'https://www.ferumi.shop';
    return raw;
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
    const videos = (product.videos || []).map((video) => String(video?.url || video || '').trim()).filter(Boolean);

    return {
        ok: true,
        item: {
            offerId: offerIdOf(product),
            contentLanguage: CONTENT_LANGUAGE,
            feedLabel: FEED_LABEL,
            title,
            description,
            link: productLink(product, baseUrl),
            imageLink: photos[0],
            additionalImageLinks: photos.slice(1, 11),
            videoLinks: videos.slice(0, 10),
            availability: availabilityOf(product),
            condition: 'new',
            brand: plainText(product.brand || 'FERUMI', 70) || 'FERUMI',
            identifierExists: false,
            mpn: String(product.sku || '').trim().slice(0, 70),
            price: moneyGs(product.price),
            salePrice: pricing.onPromo ? pricing.price : null,
            googleProductCategory: googleCategory(product),
            productType: plainText(product.category?.name || product.subcategory || 'Belleza', 750),
            versionNumber: String(new Date(product.updatedAt || Date.now()).getTime())
        },
        product
    };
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

function jsonApi(catalog, options = {}) {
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

async function loadCatalog({ Product, Promotion }) {
    const [products, promotions] = await Promise.all([
        Product.find(productForm.publicFilter()).populate('category').lean(),
        Promotion.find({ active: true }).lean()
    ]);
    return catalogFrom(products, promotionsLib.liveList(promotions));
}

module.exports = {
    CONTENT_LANGUAGE,
    FEED_LABEL,
    COUNTRY,
    CURRENCY,
    shopBase,
    stockOf,
    availabilityOf,
    googleCategory,
    mapProduct,
    catalogFrom,
    merchantInput,
    jsonApi,
    loadCatalog
};
