'use strict';

const PDFDocument = require('pdfkit');
const { formatParaguayDateTime } = require('./orders');

const MARGIN = 36;
const FOOTER_HEIGHT = 20;
const BLACK = '#000000';
const WHITE = '#ffffff';
const THIN = 0.4;
const THICK = 1;
const CELL_X = 4;
const CELL_Y = 3.5;
const BODY_SIZE = 8;
const HEADER_ROW_HEIGHT = 17;
const TOTAL_ROW_HEIGHT = 19;

const COLUMNS = [
    { key: 'number', label: 'N.º', width: 26, align: 'right' },
    { key: 'date', label: 'Fecha y hora', width: 80 },
    { key: 'detail', label: 'Detalle', width: 0 },
    { key: 'ingreso', label: 'Ventas', width: 66, align: 'right' },
    { key: 'capital', label: 'Capital', width: 66, align: 'right' },
    { key: 'egreso', label: 'Gastos y retiros', width: 72, align: 'right' }
];

// Las fuentes estándar del PDF solo cubren WinAnsi: emojis y letras decorativas saldrían como basura.
const UNSUPPORTED = /[^\x20-\x7E\u00A0-\u00FF€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ]/gu;
// Los conceptos se guardan pasados por DOMPurify, que escapa estos caracteres.
const ENTITIES = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&nbsp;': ' ' };

function cleanText(value) {
    return String(value || '')
        .replace(/&(?:amp|lt|gt|nbsp);/g, (entity) => ENTITIES[entity])
        .normalize('NFC')
        .replace(/\s+/g, ' ')
        .replace(UNSUPPORTED, (char) => char.normalize('NFKD').replace(UNSUPPORTED, ''))
        .replace(/ {2,}/g, ' ')
        .trim();
}

function amountText(value) {
    return (value || 0).toLocaleString('es-PY');
}

function twoDigits(value) {
    return String(value).padStart(2, '0');
}

// Mismas reglas que las tarjetas de /admin/caja: los retiros descuentan de la billetera de cada socio.
function monthTotals(transactions) {
    const totals = {
        ingresos: 0, capital: 0, egresos: 0, disponible: 0,
        reposicion: 0, duplicacion: 0, mayu: 0, nando: 0
    };
    for (const t of transactions) {
        if (t.type === 'capital') {
            totals.capital += t.amount;
            continue;
        }
        totals.mayu += t.profitMayu || 0;
        totals.nando += t.profitNando || 0;
        if (t.type === 'ingreso') {
            totals.ingresos += t.amount;
            totals.reposicion += t.cost || 0;
            totals.duplicacion += t.reinvestment || 0;
        } else {
            totals.egresos += t.amount;
        }
    }
    totals.disponible = totals.ingresos + totals.capital - totals.egresos;
    return totals;
}

function buildCajaReport({ transactions, year, month, address = '', issuedAt = new Date() }) {
    const monthName = new Date(year, month - 1, 1).toLocaleString('es-PY', { month: 'long' });
    const lastDay = new Date(year, month, 0).getDate();
    const period = `${twoDigits(month)}/${year}`;
    return {
        business: 'FERUMI',
        address: cleanText(address),
        monthLabel: `${monthName.charAt(0).toUpperCase()}${monthName.slice(1)} de ${year}`,
        periodLabel: `01/${period} al ${twoDigits(lastDay)}/${period}`,
        issuedLabel: formatParaguayDateTime(issuedAt),
        filename: `extracto-ferumi-${year}-${twoDigits(month)}.pdf`,
        totals: monthTotals(transactions),
        rows: transactions.map((t, index) => ({
            number: String(index + 1),
            date: formatParaguayDateTime(t.date),
            detail: cleanText(t.description) || 'Sin detalle',
            [t.type]: amountText(t.amount)
        }))
    };
}

function drawLine(doc, x1, y1, x2, y2, width) {
    doc.lineWidth(width).strokeColor(BLACK).moveTo(x1, y1).lineTo(x2, y2).stroke();
}

function drawHeading(doc, report, left, width) {
    const half = width / 2;
    const right = left + half;
    const top = doc.y;
    doc.fillColor(BLACK);
    doc.font('Helvetica-Bold').fontSize(20).text(report.business, left, top, { width: half, lineBreak: false });
    doc.font('Helvetica').fontSize(8)
        .text(report.address, left, top + 23, { width: half - 12, height: 20, ellipsis: true });
    doc.font('Helvetica-Bold').fontSize(12).text('EXTRACTO DEL MES', right, top, { width: half, align: 'right' });
    doc.fontSize(10).text(report.monthLabel, right, top + 15, { width: half, align: 'right' });
    doc.font('Helvetica').fontSize(8)
        .text(`Período: ${report.periodLabel}`, right, top + 29, { width: half, align: 'right' })
        .text(`Emitido: ${report.issuedLabel}`, right, top + 39, { width: half, align: 'right' });
    const bottom = top + 53;
    drawLine(doc, left, bottom, left + width, bottom, THICK);
    return bottom + 9;
}

function drawSummary(doc, totals, left, top, width) {
    const cells = [
        ['Total recaudado (ventas)', totals.ingresos],
        ['Capital inyectado', totals.capital],
        ['Gastos y retiros', totals.egresos],
        ['Total disponible', totals.disponible],
        ['Reposición de stock', totals.reposicion],
        ['Fondo de duplicación', totals.duplicacion],
        ['Billetera Mayu (mes)', totals.mayu],
        ['Billetera Nando (mes)', totals.nando]
    ];
    const cellWidth = width / 4;
    const cellHeight = 31;
    cells.forEach(([label, value], index) => {
        const x = left + (index % 4) * cellWidth;
        const y = top + Math.floor(index / 4) * cellHeight;
        const highlighted = index === 0;
        if (highlighted) doc.rect(x, y, cellWidth, cellHeight).fill(BLACK);
        doc.lineWidth(THIN).strokeColor(BLACK).rect(x, y, cellWidth, cellHeight).stroke();
        doc.fillColor(highlighted ? WHITE : BLACK);
        doc.font('Helvetica').fontSize(7.5).text(label, x + 6, y + 5, { width: cellWidth - 12, lineBreak: false });
        doc.font('Helvetica-Bold').fontSize(11)
            .text(`Gs. ${amountText(value)}`, x + 6, y + 15.5, { width: cellWidth - 12, align: 'right', lineBreak: false });
    });
    doc.lineWidth(THICK).rect(left, top, width, cellHeight * 2).stroke();
    return top + cellHeight * 2 + 11;
}

function drawFooters(doc, report, left, width) {
    const { start, count } = doc.bufferedPageRange();
    for (let i = 0; i < count; i++) {
        doc.switchToPage(start + i);
        const y = doc.page.height - MARGIN - 9;
        drawLine(doc, left, y - 5, left + width, y - 5, THIN);
        doc.font('Helvetica').fontSize(7.5).fillColor(BLACK);
        doc.text(`${report.business} · Extracto del mes · ${report.monthLabel}`, left, y, { width: width / 2, lineBreak: false });
        doc.text(`Página ${i + 1} de ${count}`, left + width / 2, y, { width: width / 2, align: 'right', lineBreak: false });
    }
}

function drawReport(doc, report) {
    const left = MARGIN;
    const width = doc.page.width - MARGIN * 2;
    const bottomLimit = doc.page.height - MARGIN - FOOTER_HEIGHT;
    const fixedWidth = COLUMNS.reduce((sum, column) => sum + column.width, 0);
    const columns = COLUMNS.map((column) => ({ ...column, width: column.width || width - fixedWidth }));
    const detailWidth = columns.find((column) => column.key === 'detail').width - CELL_X * 2;
    const maxDetailHeight = bottomLimit - MARGIN - HEADER_ROW_HEIGHT - TOTAL_ROW_HEIGHT - CELL_Y * 2;

    let y = drawHeading(doc, report, left, width);
    y = drawSummary(doc, report.totals, left, y, width);

    const count = report.rows.length;
    doc.font('Helvetica-Bold').fontSize(9.5).fillColor(BLACK)
        .text('Movimientos del mes', left, y, { width: width / 2, lineBreak: false });
    doc.font('Helvetica').fontSize(BODY_SIZE)
        .text(`${count} ${count === 1 ? 'movimiento' : 'movimientos'} · Importes en guaraníes (Gs.)`, left + width / 2, y + 1, { width: width / 2, align: 'right', lineBreak: false });
    y += 14;

    const drawVerticals = (top, height) => {
        let x = left;
        drawLine(doc, x, top, x, top + height, THIN);
        for (const column of columns) {
            x += column.width;
            drawLine(doc, x, top, x, top + height, THIN);
        }
    };

    const drawTableHeader = () => {
        let x = left;
        doc.font('Helvetica-Bold').fontSize(BODY_SIZE).fillColor(BLACK);
        for (const column of columns) {
            doc.text(column.label, x + CELL_X, y + 5, { width: column.width - CELL_X * 2, align: column.align, lineBreak: false });
            x += column.width;
        }
        drawVerticals(y, HEADER_ROW_HEIGHT);
        drawLine(doc, left, y, left + width, y, THICK);
        drawLine(doc, left, y + HEADER_ROW_HEIGHT, left + width, y + HEADER_ROW_HEIGHT, THICK);
        y += HEADER_ROW_HEIGHT;
    };

    drawTableHeader();

    if (!count) {
        doc.font('Helvetica').fontSize(BODY_SIZE)
            .text('No hay movimientos registrados en este mes.', left, y + 7, { width, align: 'center' });
        drawLine(doc, left, y, left, y + 22, THIN);
        drawLine(doc, left + width, y, left + width, y + 22, THIN);
        y += 22;
    }

    report.rows.forEach((row, index) => {
        doc.font('Helvetica').fontSize(BODY_SIZE);
        const detailHeight = Math.min(doc.heightOfString(row.detail, { width: detailWidth }), maxDetailHeight);
        const rowHeight = detailHeight + CELL_Y * 2;
        // La última fila viaja con los totales, para que no queden solos en una página.
        const needed = rowHeight + (index === count - 1 ? TOTAL_ROW_HEIGHT : 0);
        if (y + needed > bottomLimit) {
            doc.addPage();
            y = MARGIN;
            drawTableHeader();
            doc.font('Helvetica').fontSize(BODY_SIZE);
        }
        let x = left;
        for (const column of columns) {
            const text = row[column.key];
            if (text) {
                const options = { width: column.width - CELL_X * 2, align: column.align };
                if (column.key === 'detail') Object.assign(options, { height: detailHeight + 1, ellipsis: true });
                else options.lineBreak = false;
                doc.text(text, x + CELL_X, y + CELL_Y + 0.8, options);
            }
            x += column.width;
        }
        drawVerticals(y, rowHeight);
        y += rowHeight;
        drawLine(doc, left, y, left + width, y, THIN);
    });

    const totalsByColumn = {
        ingreso: report.totals.ingresos,
        capital: report.totals.capital,
        egreso: report.totals.egresos
    };
    doc.font('Helvetica-Bold').fontSize(BODY_SIZE + 0.5).fillColor(BLACK);
    doc.text('TOTALES DEL MES', left + CELL_X, y + 6, { lineBreak: false });
    let x = left;
    for (const column of columns) {
        if (column.key in totalsByColumn) {
            drawLine(doc, x, y, x, y + TOTAL_ROW_HEIGHT, THIN);
            doc.text(amountText(totalsByColumn[column.key]), x + CELL_X, y + 6, { width: column.width - CELL_X * 2, align: 'right', lineBreak: false });
        }
        x += column.width;
    }
    doc.lineWidth(THICK).strokeColor(BLACK).rect(left, y, width, TOTAL_ROW_HEIGHT).stroke();

    drawFooters(doc, report, left, width);
}

function renderCajaReport(report, { compress = true } = {}) {
    return new Promise((resolve, reject) => {
        const doc = new PDFDocument({
            size: 'A4',
            // Sin margen inferior: el pie se dibuja ahí y PDFKit agregaría páginas en blanco.
            margins: { top: MARGIN, left: MARGIN, right: MARGIN, bottom: 0 },
            bufferPages: true,
            compress,
            lang: 'es-PY',
            info: { Title: `Extracto del mes - ${report.monthLabel}`, Author: report.business }
        });
        const chunks = [];
        doc.on('data', (chunk) => chunks.push(chunk));
        doc.on('end', () => resolve(Buffer.concat(chunks)));
        doc.on('error', reject);
        drawReport(doc, report);
        doc.end();
    });
}

module.exports = { cleanText, monthTotals, buildCajaReport, renderCajaReport };
