# Ferumi Delivery

Módulo independiente de reparto. No modifica ventas, stock, caja clásica ni la térmica clásica.

## URLs

| Qué | URL | Acceso |
| --- | --- | --- |
| Panel de administración | `/admin/delivery` | Sesión de admin con permisos `delivery.*` |
| Repartidores (cuentas, claves) | `/admin/delivery/repartidores` | `delivery.drivers` |
| Térmica de delivery (para la impresora) | `/logistica/delivery/termica/pendientes` | Pública, sin contraseña, fondo blanco, tickets con QR apilados y un único botón "Ya imprimí - liberar todo" al final |
| App del repartidor (celular) | `/reparto` | Usuario y clave propios del repartidor |
| QR del ticket | `/d/<token>` | Token aleatorio de 22 caracteres |

La térmica de delivery vive fuera de `/admin` para poder guardarla en la impresora. Está protegida por
tokens de lote imposibles de adivinar, bloqueo de POST de otro origen, límite de pedidos por IP y `noindex`.

## Variables de entorno

- `SESSION_SECRET` (obligatoria): firma las sesiones del repartidor (`fd_session`, cookie `HttpOnly`, `SameSite=Lax`,
  `Secure` en producción).
- `MAPBOX_ACCESS_TOKEN`: token **público** (`pk.`) de Mapbox para el mapa del repartidor, la ruta optimizada
  (Optimization API) y el tramo en vivo (Directions con `driving-traffic`). También se acepta `MAPBOX_PUBLIC_TOKEN`.
  Restringilo por URL a tu dominio en el panel de Mapbox. Si falta o Mapbox falla, la app ordena las paradas con un
  cálculo local y lo avisa como "estimado". Nunca pongas un token secreto (`sk.`): no se envía al navegador.

## Flujo

1. El admin crea el repartidor (usuario + clave de al menos 8 caracteres, guardada con bcrypt).
2. La venta se registra como delivery desde la caja; el pedido queda pendiente y el stock no se toca.
3. El admin o el operador asigna el pedido. El repartidor solo ve sus pedidos.
4. El repartidor: salir hacia el cliente, llegué, confirmar entrega (cobros por productos y delivery) o no entregado.
5. Al confirmar la entrega se descuenta el stock una sola vez y se registra solo el dinero realmente cobrado.
6. Al terminar vuelve al local ("Ya llegué a Ferumi"), y pide la liquidación: efectivo en su poder menos su ganancia.
   El egreso por su ganancia se registra únicamente cuando el admin aprueba la liquidación.
