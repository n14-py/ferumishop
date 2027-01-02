'use strict';

const merchant = require('../lib/google-merchant');

module.exports = function registerGoogleMerchant(app, deps) {
    const { Product, Promotion } = deps;

    app.get('/api/google-merchant/products', async (req, res, next) => {
        try {
            const catalog = await merchant.loadCatalog({ Product, Promotion });
            res.setHeader('Cache-Control', 'public, max-age=300');
            res.json(merchant.jsonApi(catalog));
        } catch (err) {
            next(err);
        }
    });
};
