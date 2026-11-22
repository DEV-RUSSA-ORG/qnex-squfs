---
id: ART-20261122-CARD-001
target: artifact-demo
issuer: Повелитель Рой (приказ «артефакт карточки»)
priority: artifact
---
Образец карточки шины: полный контур доверия одним артефактом.
Порядок полей: id, target, issuer, priority, тело; подпись mac: (HMAC-SHA256,
bus-sign-card.sh, ключ bus_signing_devpc000, отпечаток d510bfc9657216e5);
свертка gf2: в sidecar (gf2sum.sh, CHG-2026-11-22-007); якорь истории — git (CHG-008).
mac: 21e4d02ce868f4f21a1aecdcb4e00fe4109be27a893483c10fb0d67add188fbe
