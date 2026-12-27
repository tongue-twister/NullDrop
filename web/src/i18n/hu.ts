// Hungarian UI strings for NullDrop web client (informal "tegező" style).
// Typed against MessageKey from en.ts for compile-time key parity.

import type { MessageKey } from "./en";

export const hu: Record<MessageKey, string> = {
  "brand.name": "NullDrop",
  "brand.home_aria": "NullDrop kezdőlap",

  "header.nav_aria": "Fő navigáció",
  "header.tab.send": "Küldés",
  "header.tab.receive": "Fogadás",
  "header.language.toggle": "Nyelv",

  "clearnet.banner.prefix":
    "Ez a relay nem Tor (.onion) hálózaton fut. Erős anonimitáshoz használd a ",
  "clearnet.banner.torBrowser": "Tor Browser",
  "clearnet.banner.suffix":
    " böngészőt egy .onion relay-jel, vagy futtass saját relay-t.",

  "unsupported.title": "Nem támogatott böngésző",
  "unsupported.text":
    "A NullDrop működéséhez JavaScript, WebAssembly és WebCrypto (crypto.subtle) szükséges. A Tor Browserben válaszd a Standard biztonsági szintet (a Safer és Safest szintek letiltják a WebAssembly-t).",

  "send.section_aria": "Fájl küldése",
  "send.title": "Egyszeri titkosított fájlküldés",
  "send.subtitle":
    "A fájl még a feltöltés előtt a böngésződben titkosítódik. A visszafejtő kulcs csak a link # töredékében marad, és soha nem jut el a relay-hez.",
  "send.dropzone.aria": "Válassz ki vagy húzz ide egy fájlt titkosításhoz és feltöltéshez",
  "send.dropzone.input_aria": "Fájl kiválasztása",
  "send.dropzone.title": "Húzz ide egy fájlt, vagy kattints a böngészéshez",
  "send.dropzone.hint": "Kliensoldali AEAD titkosítás · Vak relay",
  "send.file.remove_aria": "Kiválasztott fájl eltávolítása",
  "send.multifile.label": "{count} fájl kiválasztva",
  "send.multifile.total": "összesen {size}",
  "send.multifile.remove": "Eltávolítás",
  "send.multifile.license_notice":
    "Ez a relay licenckódot igényel. Többfájlos küldéshez fájlonként külön licenc kell — küldd a fájlokat egyenként.",
  "send.multifile.cap_notice":
    "Csak az első {max} fájl lesz feldolgozva. A többit küldd el egy következő csomagban.",
  "send.multifile.uploading_item": "Feltöltés {current}/{total}: {name}",
  "send.license.label": "Licenckód",
  "send.license.placeholder.required": "Kötelező — illeszd be a licenckódot",
  "send.license.placeholder.optional":
    "Opcionális — nagyobb fájlokhoz vagy hosszabb megőrzéshez",
  "send.ttl.label": "Megőrzési idő",
  "send.ttl.default": "Alapértelmezett (ingyenes)",
  "send.ttl.days": "{n} nap",
  "send.password.label": "Jelszó (opcionális)",
  "send.password.placeholder": "Hagyd üresen jelszó nélküli linkhez",
  "send.password.toggle.show": "Mutat",
  "send.password.toggle.hide": "Elrejt",
  "send.password.toggle.show_aria": "Jelszó megjelenítése",
  "send.password.toggle.hide_aria": "Jelszó elrejtése",
  "send.button.encrypt": "Titkosítás és feltöltés",
  "send.button.cancel": "Feltöltés megszakítása",
  "send.keep_open": "Ne zárd be ezt a lapot, amíg a feltöltés be nem fejeződik.",

  "send.success.title": "Egyszeri megosztási link",
  "send.success.notice":
    "Bárki, aki megkapja ezt a linket, egyszer letöltheti a fájlt. A visszafejtő kulcs a # töredékben marad, és nem hagyja el az eszközödet.",
  "send.success.url_aria": "Megosztási URL",
  "send.success.copy_aria": "Link másolása",
  "send.success.copy": "Másolás",
  "send.success.copied": "Másolva ✓",
  "send.success.password_warning":
    "Jelszóval védett link. A jelszót külön csatornán küldd el (lehetőleg ne a linkkel vagy QR-kóddal együtt). Ha elvész, a fájl nem fejthető vissza.",
  "send.success.copy_password": "Jelszó másolása",
  "send.success.download_qr": "QR letöltése (SVG)",
  "send.success.download_qr_aria": "QR-kód letöltése SVG-ként",
  "send.success.send_another": "Újabb fájl küldése",
  "send.success.title_multi": "Oszd meg ezeket a linkeket a címzettel",
  "send.success.hint_multi":
    "Minden fájl külön egyszeri drop. Oszd meg az egyes linkeket a címzettel.",
  "send.success.copy_all": "Összes link másolása",
  "send.success.copy_all_copied": "Összes másolva ✓",

  "send.pause.title": "Feltöltés megszakítva",
  "send.pause.text":
    "Ellenőrizd a kapcsolatot és próbáld újra. Vagy kattints a Mégse gombra a feltöltés megszakításához.",
  "send.pause.resume": "Feltöltés folytatása",
  "send.pause.cancel": "Mégse",
  "send.pause.reloading":
    "A lap újratöltése vagy bezárása elveszíti a feltöltési állapotot. A CLI újraindítás után is támogatja a folytatást.",

  "send.result.file_row": "{filename} · {size}",
  "send.result.row_ok": "Feltöltve",
  "send.result.row_error": "Sikertelen",
  "send.result.row_copy": "Másolás",
  "send.result.row_copied": "Másolva ✓",
  "send.result.row_qr": "QR",

  "send.warning.title": "Ez a link csak addig működik, amíg a relay fut",
  "send.warning.text":
    "Ha bezárod ezt a terminált vagy leáll a relay, a link elérhetetlenné válik, amíg újra el nem indítod — és csak akkor működik újra, ha a drop még nem járt le.",
  "send.warning.expiry_prefix": "A drop lejár: ",
  "send.warning.options_title":
    "Hogy a link az ablak bezárása után is elérhető maradjon:",
  "send.warning.label_bg": "Háttérben:",
  "send.warning.label_docker": "Ajánlott (újraindítás után is fut):",
  "send.warning.more_prefix": "Teljes leírás: ",
  "send.expiry.days_hours": "{d} nap {h} óra múlva",
  "send.expiry.hours_mins": "{h} óra {m} perc múlva",

  "trust.aria": "Biztonsági garanciák",
  "trust.e2ee_aria": "Végponttól végpontig titkosítva",
  "trust.relay": "Vak relay",
  "trust.onetime": "Egyszeri",
  "trust.onetime_aria": "Egyszeri drop",

  "receive_info.aria": "Fogadási útmutató",
  "receive_info.title": "Fájl fogadása",
  "receive_info.text":
    "Nyiss meg egy NullDrop linket a fájl fogadásához. A megosztási link tartalmazza a drop útvonalát és a visszafejtő kulcsot az URL töredékében (/d/<id>#<key>), a visszafejtés pedig helyben, a böngésződben történik.",
  "receive_info.back": "Vissza a küldéshez",

  "receive.section_aria": "Fájl fogadása",
  "receive.title": "Titkosított fájl drop",
  "receive.subtitle":
    "Ez egy egyszeri titkosított drop. Az alábbi gombra kattintva igénybe veszed a linket, a böngésződ visszafejti a fájlt, a relay pedig törli a dropot.",
  "receive.password_prompt": "Ez a link jelszóval védett.",
  "receive.password.label": "Jelszó",
  "receive.button.unlock": "Feloldás",
  "receive.password.status": "Ellenőrzés...",
  "receive.password.error": "Érvénytelen jelszó vagy sérült link",
  "receive.saveas.label": "Mentés másként",
  "receive.saveas.hint": "Csak helyi fájlnév — soha nem jut el a relay-hez.",
  "receive.button.claim": "Letöltés és visszafejtés",
  "receive.warning.claimed":
    "Drop igénybe véve. Ne töltsd újra ezt a lapot, amíg a letöltés be nem fejeződik.",
  "receive.warning.large_file":
    "Ez a fájl nagy. A legjobb eredményhez használd a CLI-t (nulldrop receive) vagy Chrome/Edge böngészőt. Ez a böngésző a memóriában puffereli a fájlt, és elfogyhat a RAM.",
  "receive.success.saved": "Fájl mentve. Ez a link mostantól érvénytelen.",
  "receive.success.saved_unconfirmed":
    "Fájl mentve. Az azonnali törlés nem erősíthető meg; a link lejár: {ts}.",
  "receive.success.copy_hash_aria": "SHA-256 hash másolása",

  "progress.initializing": "Titkosítás előkészítése...",
  "progress.pow_request": "Proof-of-work kihívás lekérése...",
  "progress.pow_solving": "Proof-of-work megoldása (nehézség: {n})...",
  "progress.pow_retrying": "A proof-of-work lejárt, újrapróbálás...",
  "progress.creating_drop": "Drop létrehozása...",
  "progress.deriving_pw": "Jelszó-kulcs levezetése...",
  "progress.claiming": "Drop igénybevétele...",
  "progress.cancelled": "Feltöltés megszakítva.",
  "progress.rate_limited_retry": "Túl sok kérés. Újrapróbálás {s} mp múlva...",
  "progress.transient_retry": "Átmeneti relay hiba ({status}). Újrapróbálás...",
  "progress.network_retry": "Hálózati hiba. Újrapróbálás...",

  "error.invalid_link": "Érvénytelen drop link.",
  "error.missing_key": "Hiányzó visszafejtő kulcs a link töredékében.",
  "error.malformed_key": "Hibás formátumú visszafejtő kulcs a link töredékében.",
  "error.unsupported_version": "Nem támogatott linkverzió.",
  "error.fragment_detail":
    "Ellenőrizd, hogy a teljes megosztási linket nyitottad-e meg, a #kulcs résszel együtt.",
  "error.reload_link_detail":
    "Töltsd be újra az eredeti megosztási linket az újrapróbáláshoz.",
  "error.expired": "A link lejárt.",
  "error.expired_detail":
    "Ezt a dropot már igénybe vették, lejárt vagy törölték.",
  "error.not_ready": "A feltöltés még folyamatban van.",
  "error.not_ready_detail":
    "A küldő még nem fejezte be a feltöltést. Várj néhány másodpercet, majd próbáld újra.",
  "error.rate_limited": "Túl sok kérés. Kérlek, várj és próbáld újra.",
  "error.rate_limited_secs":
    "Túl sok kérés. Kérlek, várj {seconds} másodpercet és próbáld újra.",
  "error.rate_limited_detail":
    "Várj az újrapróbálás előtt, vagy használj Tor-t a kilépési IP cseréjéhez.",
  "error.too_large": "A fájl meghaladja a relay méretkorlátját.",
  "error.too_large_detail":
    "Kérd meg a relay üzemeltetőjét a NULLDROP_MAX_DROP_BYTES emelésére, vagy használj magasabb korlátú licencet.",
  "error.storage_full":
    "A relay tárhelye megtelt. Próbáld később vagy használj másik relay-t.",
  "error.storage_full_detail":
    "A relay lemezkvótája megtelt. Próbáld meg később, vagy válassz másik relay-t.",
  "error.upload_interrupted": "A feltöltés megszakadt. Indíts új dropot.",
  "error.upload_interrupted_detail":
    "A feltöltés állapota megszakadt. Kérlek, indíts új feltöltést.",
  "error.pow_failed": "A proof-of-work ellenőrzés sikertelen. Próbáld újra.",
  "error.pow_failed_detail":
    "Próbáld újra. Ismételt hibánál ellenőrizd a rendszerórát.",
  "error.license_required":
    "Ez a relay licenckódot igényel. Add meg fent a licencet, vagy használj ingyenes relay-t.",
  "error.license_required_detail":
    "Add meg fent a licenckódot, vásárolj a nulldrop.com oldalon, vagy használj ingyenes relay-t.",
  "error.license_invalid": "A licenckód érvénytelen vagy hibás formátumú.",
  "error.license_invalid_detail":
    "Ellenőrizd, hogy a teljes ndl1.... karaktersort illesztetted-e be csonkolás nélkül.",
  "error.license_expired": "A licenckód lejárt.",
  "error.license_expired_detail":
    "A licenc érvényességi ideje lejárt. Kérj újat az üzemeltetőtől.",
  "error.license_not_yet_valid": "A licenckód még nem érvényes.",
  "error.license_not_yet_valid_detail": "Ellenőrizd a rendszerórádat.",
  "error.license_used": "Ezt a licenckódot már felhasználták.",
  "error.license_used_detail":
    "Minden licenc egyszer használatos. Kérj újat az üzemeltetőtől.",
  "error.network": "Hálózati hiba. Ellenőrizd a kapcsolatot és próbáld újra.",
  "error.network_detail":
    "A relay nem érhető el. Ellenőrizd a kapcsolatot és próbáld újra.",
  "error.relay": "Relay hiba. Próbáld újra.",
  "error.relay_detail":
    "Ellenőrizd a kapcsolatot és próbáld újra, ha a drop még nem járt le.",
  "error.retry": "Kérlek, próbáld újra.",
  "error.decryption_failed": "Sikertelen visszafejtés",
  "error.decryption_failed_detail":
    "Ellenőrizd a jelszót és hogy a teljes link (#... résszel együtt) sértetlen-e. A kulcs érvénytelen vagy a fájl sérült lehet.",

  "footer.a3_label": "Fenyegetési modell figyelmeztetés (A3):",
  "footer.a3_text":
    " Egy globális passzív megfigyelő, aki mindkét felet látja, korrelálhatja a forgalom időzítését. A Tor növeli a korreláció költségét, de nem oldja meg.",
  "footer.font_licenses": "Betűtípus licencek (SIL OFL 1.1)",
  "footer.docs_link": "Dokumentáció",
};
