(function () {
    'use strict';

    var form = document.getElementById('formVenta');
    var modal = document.getElementById('modalVenta');
    if (!form || !modal) return;

    var NORMAL_ACTION = form.getAttribute('action');
    var DELIVERY_ACTION = '/admin/delivery/ventas';

    var radioNormal = document.getElementById('saleModeNormal');
    var radioDelivery = document.getElementById('saleModeDelivery');
    var hint = document.getElementById('deliveryModeHint');
    var top = document.getElementById('deliveryFieldsTop');
    var pay = document.getElementById('deliveryFieldsPay');
    var idem = document.getElementById('deliveryIdemKey');
    var zoneId = document.getElementById('deliveryZoneId');
    var zoneSelect = document.getElementById('deliveryZoneSelect');
    var city = document.getElementById('deliveryCity');
    var address = document.getElementById('deliveryAddress');
    var fee = document.getElementById('deliveryFee');
    var productsAmount = document.getElementById('deliveryProductsAmount');
    var totalLabel = document.getElementById('deliveryTotalLabel');
    var mode = document.getElementById('deliveryPaymentMode');
    var paidProducts = document.getElementById('deliveryPaidProducts');
    var paidDelivery = document.getElementById('deliveryPaidDelivery');
    var methodBox = document.getElementById('deliveryMethodBox');
    var method = document.getElementById('deliveryPaymentMethod');
    var pendingBox = document.getElementById('deliveryPendingBox');
    var notes = document.getElementById('deliveryNotes');
    var itemsJson = document.getElementById('ventaItemsJson');
    var confirmStep = document.getElementById('ventaStepConfirm');
    var confirmSummary = document.getElementById('deliveryConfirmSummary');
    var customerName = form.querySelector('[name="customerName"]');
    var customerPhone = form.querySelector('[name="customerPhone"]');
    var location = form.querySelector('[name="locationCoords"]');

    var deliveryFields = [idem, zoneId, city, address, fee, mode, paidProducts, paidDelivery, method, notes];
    var zones = [];
    var zonesLoaded = false;
    var feeEdited = false;
    var paidEdited = false;
    var timer = null;

    function isDelivery() { return radioDelivery && radioDelivery.checked; }
    function gs(n) { return 'Gs. ' + Number(n || 0).toLocaleString('es-PY'); }
    function num(input) { return Math.max(0, parseInt(input.value, 10) || 0); }

    function productsTotal() {
        try {
            return JSON.parse(itemsJson.value || '[]').reduce(function (sum, item) {
                return sum + ((parseInt(item.sellPrice, 10) || 0) * (parseInt(item.quantity, 10) || 0));
            }, 0);
        } catch (e) { return 0; }
    }

    function newKey() {
        if (window.crypto && window.crypto.randomUUID) return window.crypto.randomUUID();
        return String(Date.now()) + '-' + Math.random().toString(36).slice(2);
    }

    function defaultsForMode(products, delivery) {
        switch (mode.value) {
            case 'todo_pagado': return [products, delivery];
            case 'productos_pagados': return [products, 0];
            case 'delivery_pagado': return [0, delivery];
            default: return [0, 0];
        }
    }

    function refresh() {
        if (!isDelivery()) return;
        var products = productsTotal();
        var delivery = num(fee);
        productsAmount.value = gs(products);
        totalLabel.textContent = gs(products + delivery);
        if (!paidEdited) {
            var d = defaultsForMode(products, delivery);
            paidProducts.value = d[0];
            paidDelivery.value = d[1];
        }
        var pp = Math.min(num(paidProducts), products);
        var pd = Math.min(num(paidDelivery), delivery);
        var received = pp + pd;
        var pendingProducts = products - pp;
        var pendingDelivery = delivery - pd;
        methodBox.classList.toggle('d-none', received === 0);
        method.disabled = received === 0;
        pendingBox.textContent = 'Recibido ahora: ' + gs(received) + ' · Pendiente de cobro: ' + gs(pendingProducts + pendingDelivery)
            + (pendingProducts + pendingDelivery > 0 ? ' (productos ' + gs(pendingProducts) + ', delivery ' + gs(pendingDelivery) + '). No se suma a ingresos hasta cobrarlo.' : '. Sin saldo pendiente.');
    }

    function applyMode() {
        var on = isDelivery();
        form.setAttribute('action', on ? DELIVERY_ACTION : NORMAL_ACTION);
        top.classList.toggle('d-none', !on);
        pay.classList.toggle('d-none', !on);
        hint.classList.toggle('d-none', !on);
        deliveryFields.forEach(function (el) { el.disabled = !on; });
        if (customerName) customerName.required = on;
        if (customerPhone) customerPhone.required = on;
        if (on) {
            idem.value = idem.value || newKey();
            loadZones();
            refresh();
        } else {
            idem.value = '';
            method.disabled = true;
        }
    }

    function loadZones() {
        if (zonesLoaded) return;
        zonesLoaded = true;
        fetch('/admin/delivery/api/zonas', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
            .then(function (res) { return res.ok ? res.json() : { zones: [] }; })
            .then(function (data) {
                zones = data.zones || [];
                zones.forEach(function (z) {
                    var option = document.createElement('option');
                    option.value = z.id;
                    option.textContent = z.city + (z.area ? ' · ' + z.area : '') + ' — ' + gs(z.price);
                    zoneSelect.appendChild(option);
                });
            })
            .catch(function () { zonesLoaded = false; });
    }

    function applyZone(zone) {
        zoneId.value = zone ? zone.id : '';
        if (zone) {
            city.value = zone.city;
            if (!feeEdited) fee.value = zone.price;
        }
        refresh();
    }

    function suggestFromCity() {
        var typed = city.value.trim().toLowerCase();
        if (!typed) return;
        var matches = zones.filter(function (z) { return z.city.toLowerCase() === typed; });
        var general = matches.filter(function (z) { return !z.area; });
        var pick = general.length === 1 ? general[0] : (matches.length === 1 ? matches[0] : null);
        if (pick) {
            zoneSelect.value = pick.id;
            zoneId.value = pick.id;
            if (!feeEdited) fee.value = pick.price;
            refresh();
        }
    }

    function validate() {
        var problems = [];
        if (!productsTotal()) problems.push('seleccioná al menos un producto');
        if (!customerName.value.trim()) problems.push('el nombre del cliente');
        if (String(customerPhone.value).replace(/\D/g, '').length < 9) problems.push('un WhatsApp válido');
        if (!city.value.trim()) problems.push('la ciudad');
        if (!address.value.trim() && !location.value.trim()) problems.push('la dirección o la ubicación');
        if (num(paidProducts) > productsTotal()) problems.push('lo recibido por productos supera el monto');
        if (num(paidDelivery) > num(fee)) problems.push('lo recibido por delivery supera el costo del delivery');
        return problems;
    }

    function fillConfirmSummary() {
        if (!isDelivery()) { confirmSummary.classList.add('d-none'); return; }
        var products = productsTotal();
        var delivery = num(fee);
        var pp = Math.min(num(paidProducts), products);
        var pd = Math.min(num(paidDelivery), delivery);
        confirmSummary.classList.remove('d-none');
        confirmSummary.textContent = 'Delivery a ' + (city.value || '—') + ': ' + gs(delivery) + ' · Total ' + gs(products + delivery)
            + ' · Recibido ahora ' + gs(pp + pd) + ' · Pendiente ' + gs(products + delivery - pp - pd)
            + '. El stock se descuenta recién cuando se confirma la entrega.';
    }

    radioNormal.addEventListener('change', applyMode);
    radioDelivery.addEventListener('change', applyMode);
    zoneSelect.addEventListener('change', function () {
        var zone = zones.filter(function (z) { return z.id === zoneSelect.value; })[0];
        applyZone(zone || null);
    });
    city.addEventListener('change', suggestFromCity);
    fee.addEventListener('input', function () { feeEdited = true; refresh(); });
    mode.addEventListener('change', function () { paidEdited = false; refresh(); });
    paidProducts.addEventListener('input', function () { paidEdited = true; refresh(); });
    paidDelivery.addEventListener('input', function () { paidEdited = true; refresh(); });

    modal.addEventListener('click', function (event) {
        if (!isDelivery() || !event.target.closest('#ventaBtnReview')) return;
        var problems = validate();
        if (problems.length) {
            event.stopImmediatePropagation();
            event.preventDefault();
            alert('Para el delivery falta: ' + problems.join(', ') + '.');
        }
    }, true);

    document.addEventListener('submit', function (event) {
        if (event.target !== form || !isDelivery()) return;
        var problems = validate();
        if (problems.length) {
            event.stopImmediatePropagation();
            event.preventDefault();
            alert('Para el delivery falta: ' + problems.join(', ') + '.');
        }
    }, true);

    new MutationObserver(function () {
        if (!confirmStep.classList.contains('d-none')) fillConfirmSummary();
    }).observe(confirmStep, { attributes: true, attributeFilter: ['class'] });

    modal.addEventListener('shown.bs.modal', function () {
        if (isDelivery()) idem.value = newKey();
        if (timer) clearInterval(timer);
        timer = setInterval(refresh, 300);
    });
    modal.addEventListener('hidden.bs.modal', function () {
        if (timer) { clearInterval(timer); timer = null; }
        radioNormal.checked = true;
        feeEdited = false;
        paidEdited = false;
        fee.value = '';
        city.value = '';
        address.value = '';
        notes.value = '';
        paidProducts.value = '';
        paidDelivery.value = '';
        if (customerName) customerName.value = '';
        if (customerPhone) customerPhone.value = '';
        if (location) location.value = '';
        zoneSelect.value = '';
        zoneId.value = '';
        mode.value = 'todo_pendiente';
        applyMode();
    });

    window.addEventListener('pageshow', function (event) {
        if (event.persisted) window.location.reload();
    });

    applyMode();
})();
