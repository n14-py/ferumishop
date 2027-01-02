'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const merchant = require('../lib/google-merchant');

const sample = {
    _id: '6b10d10c978048f2ae2016ae',
    name: 'Pestañas Ferumi Natural 3D – Mini',
    commercialTitle: 'Pestañas Ferumi Natural 3D Mini',
    shortDescription: 'Pestañas naturales 3D para uso diario.',
    description: '<p>Pestañas <strong>naturales</strong> 3D.</p>',
    price: 20000,
    promoPrice: 0,
    isOnPromo: false,
    stock: 245,
    status: 'activo',
    isForSale: true,
    brand: 'FERUMI',
    sku: '',
    slug: 'pestanas-natural-3d-mini',
    photos: [
        'https://res.cloudinary.com/demo/image/upload/a.jpg',
        'https://res.cloudinary.com/demo/image/upload/b.jpg'
    ],
    category: { name: 'Pestañas' },
    updatedAt: new Date('2026-12-01T00:00:00.000Z')
};

test('maps a Ferumi product to Merchant Center fields', () => {
    const mapped = merchant.mapProduct(sample, [], { baseUrl: 'https://www.ferumi.shop' });
    assert.equal(mapped.ok, true);
    assert.equal(mapped.item.offerId, sample._id);
    assert.equal(mapped.item.title, 'Pestañas Ferumi Natural 3D Mini');
    assert.equal(mapped.item.link, 'https://www.ferumi.shop/producto/pestanas-natural-3d-mini');
    assert.equal(mapped.item.price, 20000);
    assert.equal(mapped.item.salePrice, null);
    assert.equal(mapped.item.availability, 'in_stock');
    assert.equal(mapped.item.googleProductCategory, '2761');
    assert.equal(mapped.item.additionalImageLinks.length, 1);
});

test('uses sale price when a product promotion is live', () => {
    const mapped = merchant.mapProduct({
        ...sample,
        isOnPromo: true,
        promoPrice: 15000
    });
    assert.equal(mapped.item.price, 20000);
    assert.equal(mapped.item.salePrice, 15000);
});

test('marks zero stock as out of stock and sums variant stock', () => {
    assert.equal(merchant.availabilityOf({ ...sample, stock: 0 }), 'out_of_stock');
    assert.equal(merchant.stockOf({
        hasVariants: true,
        variants: [{ stock: 2 }, { stock: 3 }],
        stock: 0
    }), 5);
});

test('xml feed uses Google RSS namespace and PYG prices', () => {
    const catalog = merchant.catalogFrom([sample, { ...sample, photos: [], name: 'Sin foto' }]);
    const xml = merchant.xmlFeed(catalog, { baseUrl: 'https://www.ferumi.shop' });
    assert.match(xml, /xmlns:g="http:\/\/base.google.com\/ns\/1.0"/);
    assert.match(xml, /<g:id>6b10d10c978048f2ae2016ae<\/g:id>/);
    assert.match(xml, /<g:price>20000 PYG<\/g:price>/);
    assert.match(xml, /<g:identifier_exists>no<\/g:identifier_exists>/);
    assert.equal(catalog.skipped.length, 1);
    assert.equal(catalog.items.length, 1);
});

test('json feed uses Merchant API productInputs shape', () => {
    const catalog = merchant.catalogFrom([sample]);
    const json = merchant.jsonFeed(catalog, { baseUrl: 'https://www.ferumi.shop' });
    assert.equal(json.currency, 'PYG');
    assert.equal(json.feedLabel, 'PY');
    assert.equal(json.products[0].offerId, sample._id);
    assert.equal(json.products[0].productAttributes.price.amountMicros, '20000000000');
    assert.equal(json.products[0].productAttributes.availability, 'IN_STOCK');
    assert.equal(json.products[0].productAttributes.condition, 'NEW');
});

test('glue and nails get their Google categories', () => {
    assert.equal(merchant.googleCategory({ name: 'Pegamento Lanell', category: { name: 'Pegamentos' } }), '7256');
    assert.equal(merchant.googleCategory({ name: 'Uñas Press On', category: { name: 'Uñas' } }), '4218');
});
