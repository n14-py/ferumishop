'use strict';

const merchant = require('../lib/google-merchant');
const productForm = require('../lib/product-form');

function feedHeaders(res, type) {
    res.setHeader('Content-Type', type);
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.setHeader('X-Robots-Tag', 'noindex');
}

module.exports = function registerGoogleMerchant(app, deps) {
    const { Product, Promotion, SiteConfig, requireAdmin } = deps;

    async function catalog() {
        return merchant.loadCatalog({ Product, Promotion });
    }

    app.get(['/google-merchant.xml', '/feeds/google-merchant.xml'], async (req, res, next) => {
        try {
            const data = await catalog();
            feedHeaders(res, 'application/xml; charset=utf-8');
            res.send(merchant.xmlFeed(data));
        } catch (err) {
            next(err);
        }
    });

    app.get(['/feeds/google-merchant.json', '/api/google-merchant/products'], async (req, res, next) => {
        try {
            const data = await catalog();
            feedHeaders(res, 'application/json; charset=utf-8');
            res.json(merchant.jsonFeed(data));
        } catch (err) {
            next(err);
        }
    });

    app.get('/admin/google-merchant', requireAdmin, async (req, res, next) => {
        try {
            const [data, siteConfig] = await Promise.all([
                catalog(),
                SiteConfig.findOne({ configKey: 'main_config' })
            ]);
            const config = merchant.merchantConfig(siteConfig || {});
            const baseUrl = merchant.shopBase();
            res.render('admin/google-merchant', {
                pageTitle: 'Google Merchant',
                items: data.items,
                skipped: data.skipped,
                xmlUrl: `${baseUrl}/google-merchant.xml`,
                jsonUrl: `${baseUrl}/feeds/google-merchant.json`,
                apiUrl: `${baseUrl}/api/google-merchant/products`,
                sourceName: config.displayName,
                merchantId: config.accountId,
                dataSource: (siteConfig && siteConfig.googleMerchantDataSource) || config.dataSource,
                apiReady: config.ready,
                hasServiceAccount: Boolean(config.serviceAccount),
                success: req.session.success,
                error: req.session.error,
                syncResult: req.session.merchantSync || null
            });
            delete req.session.success;
            delete req.session.error;
            delete req.session.merchantSync;
        } catch (err) {
            next(err);
        }
    });

    app.post('/admin/google-merchant/config', requireAdmin, async (req, res) => {
        try {
            const merchantId = String(req.body.googleMerchantId || '').replace(/\D/g, '');
            const sourceName = String(req.body.googleMerchantSourceName || merchant.DEFAULT_SOURCE_NAME).trim().slice(0, 80) || merchant.DEFAULT_SOURCE_NAME;
            const dataSource = String(req.body.googleMerchantDataSource || '').trim().slice(0, 200);
            await SiteConfig.findOneAndUpdate(
                { configKey: 'main_config' },
                {
                    $set: {
                        googleMerchantId: merchantId,
                        googleMerchantSourceName: sourceName,
                        googleMerchantDataSource: dataSource
                    }
                },
                { upsert: true }
            );
            req.session.success = 'Datos de Merchant Center guardados.';
        } catch (err) {
            req.session.error = err.message;
        }
        res.redirect('/admin/google-merchant');
    });

    app.post('/admin/google-merchant/sync', requireAdmin, async (req, res) => {
        try {
            const siteConfig = await SiteConfig.findOne({ configKey: 'main_config' });
            const [products, promotions] = await Promise.all([
                Product.find(productForm.publicFilter()).populate('category').lean(),
                Promotion.find({ active: true }).lean()
            ]);
            const result = await merchant.syncCatalog({ products, promotions, siteConfig });
            if (siteConfig && result.dataSource && siteConfig.googleMerchantDataSource !== result.dataSource) {
                siteConfig.googleMerchantDataSource = result.dataSource;
                await siteConfig.save();
            }
            req.session.merchantSync = {
                uploaded: result.uploaded,
                failed: result.failed,
                dataSource: result.dataSource
            };
            req.session.success = `Se enviaron ${result.uploaded} productos a Merchant Center.`;
            if (result.failed) req.session.error = `${result.failed} productos no se pudieron enviar.`;
        } catch (err) {
            req.session.error = err.message;
        }
        res.redirect('/admin/google-merchant');
    });
};
