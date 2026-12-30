'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const shop = require('../lib/orders');
const { cleanText, monthTotals, buildCajaReport, renderCajaReport } = require('../lib/caja-report');

const date = (day) => new Date(Date.UTC(2026, 10, day, 15, 0));

function sampleMonth() {
    return [
        { type: 'ingreso', description: 'Venta: Labial (x2)', amount: 100000, ...shop.cajaSplit(100000, 30000), date: date(1) },
        { type: 'capital', description: 'Aporte', amount: 500000, date: date(2) },
        { type: 'egreso', description: 'Bolsas &amp; cajas', amount: 20000, date: date(3) },
        { type: 'egreso', description: 'Retiro de fondos: Mayu', amount: 15000, profitMayu: -15000, profitNando: 0, date: date(4) }
    ];
}

async function pdfPages(report) {
    const raw = (await renderCajaReport(report, { compress: false })).toString('latin1');
    assert.match(raw, /^%PDF-/);
    return [...raw.matchAll(/stream\r?\n([\s\S]*?)endstream/g)]
        .map(([, stream]) => [...stream.matchAll(/\[([^\]]*)\] TJ/g)]
            .map(([, parts]) => [...parts.matchAll(/<([0-9a-f]*)>/gi)]
                .map(([, hex]) => Buffer.from(hex, 'hex').toString('latin1')).join(''))
            .join('\n'))
        .filter(Boolean);
}

test('month totals follow the caja cards, withdrawals included', () => {
    assert.deepEqual(monthTotals(sampleMonth()), {
        ingresos: 100000,
        capital: 500000,
        egresos: 35000,
        disponible: 565000,
        reposicion: 30000,
        duplicacion: 30000
    });
});

test('statement shows business, month, movements and totals', async () => {
    const report = buildCajaReport({ transactions: sampleMonth(), year: 2026, month: 11, address: 'Capiatá, Ruta 1' });
    assert.equal(report.filename, 'extracto-ferumi-2026-11.pdf');
    assert.equal(report.periodLabel, '01/11/2026 al 30/11/2026');
    const pages = await pdfPages(report);
    assert.equal(pages.length, 1);
    for (const text of ['FERUMI', 'EXTRACTO DEL MES', 'Noviembre de 2026', 'Total recaudado', 'Gs. 100.000', 'Gs. 565.000', 'Bolsas & cajas', 'Retiro de fondos: Mayu', 'Página 1 de 1']) {
        assert.ok(pages[0].includes(text), `falta "${text}"`);
    }
    assert.doesNotMatch(pages[0], /Billetera/);
});

test('long months repeat the table header and never leave the totals alone', async () => {
    for (let count = 32; count <= 82; count++) {
        const transactions = Array.from({ length: count }, (_, i) => ({
            type: 'ingreso', description: `Venta: Producto ${i + 1} (x1)`, amount: 1000, date: date(1 + (i % 28))
        }));
        const pages = await pdfPages(buildCajaReport({ transactions, year: 2026, month: 11 }));
        pages.forEach((page, i) => {
            assert.ok(page.includes('Fecha y hora'));
            assert.ok(page.includes(`Página ${i + 1} de ${pages.length}`));
        });
        const last = pages[pages.length - 1];
        assert.ok(last.includes('TOTALES DEL MES'));
        assert.ok(last.includes(`Producto ${count} (x1)`));
    }
});

test('an empty month still renders one page with zero totals', async () => {
    const pages = await pdfPages(buildCajaReport({ transactions: [], year: 2026, month: 2 }));
    assert.equal(pages.length, 1);
    assert.ok(pages[0].includes('No hay movimientos registrados en este mes.'));
    assert.ok(pages[0].includes('Gs. 0'));
    assert.ok(pages[0].includes('01/02/2026 al 28/02/2026'));
});

test('oversized descriptions stay on one row and do not add stray pages', async () => {
    const transactions = [
        { type: 'ingreso', description: 'Pestañas '.repeat(1500), amount: 1000, date: date(1) },
        { type: 'ingreso', description: 'X'.repeat(400), amount: 1000, date: date(2) }
    ];
    const pages = await pdfPages(buildCajaReport({ transactions, year: 2026, month: 11 }));
    assert.ok(pages.length <= 3);
    assert.ok(pages[pages.length - 1].includes('TOTALES DEL MES'));
});

test('text is reduced to characters the PDF fonts can draw', () => {
    assert.equal(cleanText('Labial 💄 mate'), 'Labial mate');
    assert.equal(cleanText('𝗣𝗿𝗼𝗺𝗼 niño'), 'Promo niño');
    assert.equal(cleanText("Avañe'ẽ"), "Avañe'e");
    assert.equal(cleanText('Bolsas &amp; cajas\n&lt;chicas&gt;'), 'Bolsas & cajas <chicas>');
});
