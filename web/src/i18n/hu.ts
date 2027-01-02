// Hungarian UI strings for NullDrop web client (informal "tegező" style).
// Typed against MessageKey from en.ts for compile-time key parity.

import type { MessageKey } from "./en";

export const hu: Record<MessageKey, string> = {
  "brand.name": "NullDrop",
  "brand.home_aria": "NullDrop kezdőlap",

  "header.nav_aria": "Fő navigáció",
  "header.tab.send": "Küldés",
  "header.tab.receive": "Fogadás",
  "header.theme.to_dark": "Sötét",
  "header.theme.to_light": "Világos",
  "header.theme.to_dark_aria": "Váltás sötét témára",
  "header.theme.to_light_aria": "Váltás világos témára",
  "header.language.toggle": "Nyelv",
  "header.relay.unreachable": "nem elérhető",

  "clearnet.banner.text":
    "Ez a relay nem Tor hálózaton fut. Láthatja az IP-címedet.",

  "unsupported.title": "Nem támogatott böngésző",
  "unsupported.text":
    "Ez a böngésző nem támogatja a szükséges titkosítási funkciókat. A Tor Browserben válaszd a Standard biztonsági szintet (a Safer és Safest szintek letiltják a szükséges böngészőfunkciókat).",

  "send.section_aria": "Fájl küldése",
  "send.title": "Küldés",
  "send.subtitle":
    "A fájlok ebben a böngészőben titkosítódnak. A relay csak titkosított adatot tárol.",
  "send.mode.file": "Fájl",
  "send.mode.text": "Szöveg",
  "send.text.label": "Titkos tartalom",
  "send.text.placeholder":
    "Illeszd be ide a titkos szöveget. A böngésződben titkosítódik feltöltés előtt.",
  "send.text.name_label": "Fájlnév (a dropban titkosítva)",
  "send.text.counter": "{chars} karakter ({size})",
  "send.diceware.button": "Erős jelmondat generálása",
  "send.diceware.entropy": "{bits} bit entrópia",
  "send.drop_overlay.text": "Húzd ide a fájlokat a titkosításhoz",
  "send.dropzone.aria":
    "Válassz ki vagy húzz ide fájlokat titkosításhoz és feltöltéshez",
  "send.dropzone.input_aria": "Fájlok kiválasztása",
  "send.dropzone.title": "Nincs kijelölt fájl. Húzd ide vagy válassz.",
  "send.dropzone.hint":
    "Húzz be több fájlt csomagoláshoz, vagy illessz be (Ctrl+V / Cmd+V).",
  "send.file.remove_aria": "Kiválasztott fájl eltávolítása",
  "send.multifile.label": "{count} fájl kiválasztva",
  "send.multifile.total": "összesen {size}",
  "send.multifile.remove": "Eltávolítás",
  "send.multifile.add_more": "Fájlok hozzáadása",
  "send.multifile.clear_all": "Összes törlése",
  "send.multifile.license_notice":
    "Ez a relay licenckódot igényel. Többfájlos küldéshez fájlonként külön licenc kell, ezért küldd a fájlokat egyenként.",
  "send.multifile.cap_notice":
    "Csak az első {max} fájl lesz feldolgozva. A többit küldd el egy következő csomagban.",
  "send.multifile.uploading_item": "Feltöltés {current}/{total}: {name}",
  "send.license.label": "Licenckód",
  "send.license.placeholder.required": "Kötelező: illeszd be a licenckódot",
  "send.license.placeholder.optional":
    "Opcionális: nagyobb fájlokhoz vagy hosszabb megőrzéshez",
  "send.ttl.label": "Megőrzési idő",
  "send.ttl.default": "Alapértelmezett (ingyenes)",
  "send.ttl.days": "{n} nap",
  "send.password.label": "Jelszó (opcionális)",
  "send.password.placeholder": "Hagyd üresen jelszó nélküli linkhez",
  "send.password.toggle.show": "Mutat",
  "send.password.toggle.hide": "Elrejt",
  "send.password.toggle.show_aria": "Jelszó megjelenítése",
  "send.password.toggle.hide_aria": "Jelszó elrejtése",
  "send.omit_filename.label": "Fájlnév elhagyása a titkosított metaadatból",
  "send.button.encrypt": "Titkosítás és feltöltés",
  "send.button.cancel": "Feltöltés megszakítása",
  "send.keep_open": "Ne zárd be ezt a lapot, amíg a feltöltés be nem fejeződik.",

  "send.receipt.file": "Fájl",
  "send.receipt.size": "Méret",
  "send.receipt.expires": "Lejárat",
  "send.receipt.unnamed": "névtelen",
  "send.receipt.bundle": "{count} fájl (csomag)",

  "split_url.sent_to_relay": "a relay-nek küldve",
  "split_url.never_sent": "soha nem jut el a relay-hez",
  "split_url.password_locked": "jelszóval zárolt kulcs",
  "split_url.redacted": "[memóriában tartva]",
  "split_url.redacted_pw": "p1.[jelszóval zárolva]",

  "send.success.title": "Nyugta",
  "send.success.url_aria": "Megosztási URL",
  "send.success.copy_aria": "Link másolása",
  "send.success.copy_link": "Link másolása",
  "send.success.copy_cli": "CLI másolása",
  "send.success.copy_cli_aria": "CLI fogadási parancs másolása",
  "send.success.copy": "Másolás",
  "send.success.copied": "Másolva",
  "send.success.show_qr": "QR megjelenítése",
  "send.success.hide_qr": "QR elrejtése",
  "send.success.qr_scan_hint": "Olvasd be mobilon a megnyitáshoz",
  "send.success.qr_pw_caption": "A jelszó nincs a QR-kódban",
  "send.success.password_warning":
    "Jelszóval védett link. A jelszót külön csatornán küldd el. Ha elvész, a fájl nem fejthető vissza.",
  "send.success.copy_password": "Jelszó másolása",
  "send.success.download_qr": "QR letöltése (SVG)",
  "send.success.download_qr_aria": "QR-kód letöltése SVG-ként",
  "send.success.send_another": "Újabb fájl küldése",
  "send.success.title_multi": "Nyugták",
  "send.success.hint_multi": "Minden fájl külön egyszeri drop.",
  "send.success.copy_all": "Összes link másolása",
  "send.success.copy_all_copied": "Összes másolva",

  "send.pause.title": "Feltöltés megszakítva",
  "send.pause.text":
    "Ellenőrizd a kapcsolatot és folytasd, vagy szakítsd meg a feltöltést.",
  "send.pause.resume": "Feltöltés folytatása",
  "send.pause.cancel": "Mégse",
  "send.pause.reloading":
    "A lap újratöltése vagy bezárása elveszíti a feltöltési állapotot. A CLI újraindítás után is támogatja a folytatást.",

  "send.result.file_row": "{filename} ({size})",
  "send.result.row_ok": "Feltöltve",
  "send.result.row_error": "Sikertelen",
  "send.result.row_copy": "Link másolása",
  "send.result.row_qr": "QR megjelenítése",

  "send.warning.title": "Ez a link csak addig működik, amíg a relay fut",
  "send.warning.text":
    "Ha leáll a relay, a link elérhetetlenné válik, amíg lejárat előtt újra el nem indítod.",
  "send.warning.expiry_prefix": "A drop lejár: ",
  "send.warning.options_title":
    "Hogy a link az ablak bezárása után is elérhető maradjon:",
  "send.warning.label_bg": "Háttérben:",
  "send.warning.label_docker": "Ajánlott (újraindítás után is fut):",
  "send.warning.more_prefix": "Teljes leírás: ",
  "send.expiry.days_hours": "{d} nap {h} óra múlva",
  "send.expiry.hours_mins": "{h} óra {m} perc múlva",

  "receive_info.aria": "Fogadási útmutató",
  "receive_info.title": "Fogadás",
  "receive_info.text":
    "Nyiss meg egy NullDrop linket (/d/<id>#<key>) a fájl helyi visszafejtéséhez és letöltéséhez.",
  "receive_info.input_label": "Illessz be egy NullDrop linket",
  "receive_info.input_placeholder": "https://.../d/<id>#<key>",
  "receive_info.open": "Megnyitás",
  "receive_info.error.invalid":
    "Adj meg egy érvényes NullDrop linket (/d/<id>#<key>).",
  "receive_info.error.cross_origin":
    "Ez a link egy másik relay-hez tartozik. Nyisd meg közvetlenül a böngésző címsorában.",
  "receive_info.back": "Vissza a küldéshez",

  "receive.section_aria": "Fájl fogadása",
  "receive.title": "Fogadás",
  "receive.subtitle":
    "A fájlok ebben a böngészőben titkosítódnak. A relay csak titkosított adatot tárol.",
  "receive.manifest.file": "Fájl",
  "receive.manifest.protection": "Védelem",
  "receive.manifest.lifecycle": "Élettartam",
  "receive.manifest.protection_plain": "AES-256-GCM",
  "receive.manifest.protection_pw": "AES-256-GCM, jelszóval védett (Argon2id)",
  "receive.manifest.lifecycle_val":
    "Egy sikeres letöltés után visszaállíthatatlan a relay-ről",
  "receive.password_prompt": "A kulcs feloldásához jelszó szükséges.",
  "receive.password.note": "Hibás jelszó nem érvényteleníti ezt a linket.",
  "receive.password.label": "Jelszó",
  "receive.button.unlock": "Feloldás",
  "receive.password.status": "Kulcs levezetése (Argon2id m=64 MiB, t=3, p=4)...",
  "receive.password.error":
    "Érvénytelen jelszó vagy sérült link. A link továbbra is érvényes.",
  "receive.saveas.label": "Mentés másként",
  "receive.saveas.hint": "Csak helyi fájlnév, soha nem jut el a relay-hez.",
  "receive.button.claim": "Feloldás és letöltés",
  "receive.warning.claimed":
    "Drop igénybe véve. Ne töltsd újra ezt a lapot, amíg a letöltés be nem fejeződik.",
  "receive.warning.large_file":
    "Ez a fájl nagy. A legjobb eredményhez használd a CLI-t (nulldrop receive) vagy Chrome/Edge böngészőt. Ez a böngésző a memóriában puffereli a fájlt.",
  "receive.success.saved": "Fájl mentve. Ez a link mostantól érvénytelen.",
  "receive.success.saved_unconfirmed":
    "Fájl mentve. Az azonnali törlés nem erősíthető meg; a link lejár: {ts}.",
  "receive.success.bundle_ready":
    "Csomag visszafejtve ({count} fájl). Ez a link mostantól érvénytelen.",
  "receive.success.bundle_ready_unconfirmed":
    "Csomag visszafejtve ({count} fájl). Az azonnali törlés nem erősíthető meg; a link lejár: {ts}.",
  "receive.bundle.summary": "{count} fájl, összesen {size}",
  "receive.bundle.col_file": "Fájl",
  "receive.bundle.col_size": "Méret",
  "receive.bundle.download": "Letöltés",
  "receive.bundle.saved": "Mentve",
  "receive.bundle.download_all": "Összes letöltése",
  "receive.success.copy_hash_aria": "SHA-256 hash másolása",
  "receive.success.send_another": "Fájl küldése",
  "receive.view_as_text": "Megtekintés szövegként",
  "receive.text_preview.copy": "Szöveg másolása",

  "crypto.engine.webcrypto": "WebCrypto AES-256-GCM",
  "crypto.engine.wasm": "WASM AES-256-GCM",

  "progress.initializing": "Titkosítás előkészítése...",
  "progress.pow_request": "Proof-of-work kihívás lekérése...",
  "progress.pow_solving": "Proof-of-work megoldása (nehézség: {n})...",
  "progress.pow_retrying": "A proof-of-work lejárt, újrapróbálás...",
  "progress.creating_drop": "Drop létrehozása...",
  "progress.deriving_pw": "Kulcs levezetése (Argon2id m=64 MiB, t=3, p=4)...",
  "progress.claiming": "Drop igénybevétele...",
  "progress.cancelled": "Feltöltés megszakítva.",
  "progress.rate_limited_retry": "Túl sok kérés. Újrapróbálás {s} mp múlva...",
  "progress.transient_retry": "Átmeneti relay hiba ({status}). Újrapróbálás...",
  "progress.network_retry": "Hálózati hiba. Újrapróbálás...",

  "error.invalid_link": "Érvénytelen drop link.",
  "error.missing_key": "A visszafejtő kulcs hiányzik ebből a linkből.",
  "error.malformed_key": "A linkben lévő visszafejtő kulcs hibás formátumú.",
  "error.unsupported_version": "Nem támogatott linkverzió.",
  "error.fragment_detail":
    "Nyisd meg a teljes linket a # töredékkel együtt.",
  "error.reload_link_detail":
    "Töltsd be újra az eredeti megosztási linket az újrapróbáláshoz.",
  "error.expired": "Ez a drop már nem elérhető.",
  "error.expired_detail":
    "Már igénybe vették, lejárt vagy törölték.",
  "error.not_ready": "A feltöltés még folyamatban van.",
  "error.not_ready_detail":
    "Várj néhány másodpercet, amíg a küldő befejezi, majd próbáld újra.",
  "error.rate_limited": "Túl sok kérés. Várj és próbáld újra.",
  "error.rate_limited_secs":
    "Túl sok kérés. Várj {seconds} másodpercet és próbáld újra.",
  "error.rate_limited_detail":
    "Várj az újrapróbálás előtt, vagy használj Tor-t a kilépési IP cseréjéhez.",
  "error.too_large": "A fájl meghaladja a relay méretkorlátját.",
  "error.too_large_detail":
    "Kérd meg a relay üzemeltetőjét a NULLDROP_MAX_DROP_BYTES emelésére, vagy használj magasabb korlátú licencet.",
  "error.storage_full":
    "A relay tárhelye megtelt. Próbáld később vagy használj másik relay-t.",
  "error.storage_full_detail": "A relay lemezkvótája megtelt.",
  "error.upload_interrupted": "A feltöltés megszakadt. Indíts új dropot.",
  "error.upload_interrupted_detail": "A feltöltés állapota megszakadt.",
  "error.pow_failed": "A proof-of-work ellenőrzés sikertelen. Próbáld újra.",
  "error.pow_failed_detail":
    "Ismételt hibánál ellenőrizd a rendszerórát.",
  "error.license_required":
    "Ez a relay licenckódot igényel. Add meg fent a licencet, vagy használj ingyenes relay-t.",
  "error.license_required_detail":
    "Add meg fent a licenckódot, vagy használj ingyenes relay-t.",
  "error.license_invalid": "A licenckód érvénytelen vagy hibás formátumú.",
  "error.license_invalid_detail":
    "Ellenőrizd, hogy a teljes ndl1.... karaktersort illesztetted-e be csonkolás nélkül.",
  "error.license_expired": "A licenckód lejárt.",
  "error.license_expired_detail": "Kérj új licencet az üzemeltetőtől.",
  "error.license_not_yet_valid": "A licenckód még nem érvényes.",
  "error.license_not_yet_valid_detail": "Ellenőrizd a rendszerórádat.",
  "error.license_used": "Ezt a licenckódot már felhasználták.",
  "error.license_used_detail":
    "Minden licenc egyszer használatos. Kérj újat az üzemeltetőtől.",
  "error.credit_used": "Ezt a kvótakreditet már felhasználták.",
  "error.credit_used_detail":
    "Automatikus átugrás nélkül leállítva a dropok összekapcsolásának elkerüléséhez. Nyiss új Tor-áramkört, és távolítsd el a felhasznált kreditet az újrapróbálás előtt.",
  "error.credit_invalid": "A kvótakredit érvénytelen vagy hibás formátumú.",
  "error.credit_invalid_detail":
    "Ellenőrizd, hogy az ndc1. token vagy az .ndcredits füzet nem sérült-e.",
  "error.credit_expired": "A kvótakredit korszaka lejárt.",
  "error.credit_expired_detail":
    "A kreditek a korszak hónapjának kezdetétől 90 napig érvényesek.",
  "error.credit_limit_exceeded": "A drop meghaladja a relay maximális kreditméret-korlátját.",
  "error.credit_limit_exceeded_detail":
    "Válassz kisebb fájlt, vagy oszd több dropra.",
  "error.epoch_unknown": "A kredit korszak-kulcsa nincs rögzítve ezen a relay-en.",
  "error.epoch_unknown_detail":
    "Tartsd meg a # epoch_cert:<kid>:<cert> sort az .ndcredits füzetedből.",
  "error.epoch_cert_invalid": "A korszak-tanúsítvány érvénytelen vagy nem megbízható.",
  "error.epoch_cert_invalid_detail":
    "A relay elutasította a korszak-tanúsítvány aláírását vagy ujjlenyomatát.",
  "error.insufficient_credits": "Nincs elég betöltött kvótakredit.",
  "error.insufficient_credits_detail":
    "Tölts be több .ndcredits fájlt vagy vásárolj kreditcsomagot a feltöltés előtt.",
  "error.network": "Hálózati hiba. Ellenőrizd a kapcsolatot és próbáld újra.",
  "error.network_detail": "A relay nem érhető el.",
  "error.relay": "Relay hiba. Próbáld újra.",
  "error.relay_detail":
    "Ellenőrizd a kapcsolatot és próbáld újra, ha a drop még nem járt le.",
  "error.retry": "Próbáld újra.",
  "error.decryption_failed": "Sikertelen visszafejtés.",
  "error.decryption_failed_detail":
    "Ellenőrizd a jelszót és hogy a teljes link (#p1. vagy a kulcs töredék) sértetlen-e.",
  "error.newer_version": "Újabb NullDrop verzió szükséges.",
  "error.newer_version_detail":
    "Ezt a fájlt egy újabb NullDrop verzió hozta létre. Frissíts a visszafejtéshez.",
  "error.text_empty": "Először írj be szöveget a titkosításhoz.",
  "error.text_too_large":
    "A szöveg túl nagy ({size}). Használj fájlt helyette, vagy emeld a relay méretkorlátját.",
  "error.bundle_invalid_filename": "Érvénytelen fájlnév a csomagban: {name}",
  "error.bundle_invalid_filename_detail":
    "Nevezd át a fájlt érvényes, nem üres fájlnévre, fenntartott nevek és tiltott karakterek nélkül.",
  "error.bundle_duplicate_filename": "Duplikált fájlnév a csomagban: {name}",
  "error.bundle_duplicate_filename_detail":
    "A csomagban minden fájlnak egyedi névvel kell rendelkeznie (kis- és nagybetűtől függetlenül).",
  "error.bundle_metadata_too_large":
    "A csomag metaadata meghaladja a 4 KiB-os korlátot; küldj kevesebb fájlt vagy rövidebb fájlneveket.",
  "error.bundle_metadata_too_large_detail":
    "Csökkentsd a fájlok számát vagy rövidítsd a fájlneveket, majd próbáld újra.",
  "error.bundle_invalid_manifest": "A csomag jegyzéke érvénytelen vagy sérült.",
  "error.bundle_invalid_manifest_detail":
    "A visszafejtett csomag metaadata megbukott az ellenőrzésen. Egyetlen fájl sem lett kiadva.",

  "footer.a3_label": "Fenyegetési modell figyelmeztetés (A3):",
  "footer.a3_text":
    " Egy globális passzív megfigyelő, aki mindkét felet látja, korrelálhatja a forgalom időzítését. A Tor növeli a korreláció költségét, de nem oldja meg.",
  "footer.font_licenses": "Betűtípus licencek (SIL OFL 1.1)",
  "footer.docs_link": "Dokumentáció",
  "footer.status_transparency": "Állapot és átláthatóság",

  "send.success.share_link": "Megosztás",
  "send.success.revoke_btn": "Azonnali megsemmisítés / visszavonás",
  "send.success.revoke_confirm": "Kattints újra a végleges törléshez",
  "send.success.revoked_notice":
    "A drop véglegesen törölve lett a relay-ről. Ez a link már érvénytelen.",

  "status.modal.title": "Relay állapot és korszak-átláthatóság",
  "status.modal.subtitle":
    "Nyilvános, PII-mentes relay metaadatok és aktív havi RSA-2048 korszak-kulcs ujjlenyomatok a független kulcscímkézés-ellenőrzéshez.",
  "status.modal.loading": "Relay állapot betöltése...",
  "status.modal.version": "Verzió",
  "status.modal.uptime": "Üzemidő",
  "status.modal.credits": "Vak kreditek",
  "status.modal.credits_on": "Engedélyezve",
  "status.modal.credits_off": "Letiltva",
  "status.modal.no_epochs": "Még nincs rögzített aktív havi korszak-kulcs.",
  "status.modal.epoch_label": "Korszak",
  "status.modal.copy_fp": "SHA-256 másolása",
  "status.modal.error": "Nem sikerült betölteni a relay állapotát. Próbáld újra.",

  "admin.auth.title": "Admin hitelesítés",
  "admin.auth.label": "Admin token",
  "admin.auth.unlock": "Feloldás",
  "admin.auth.lock": "Zárolás / Token törlése",

  "payment.header_btn": "Bővítés",
  "payment.buy_license_btn": "Licenc vásárlása",
  "payment.upgrade_btn": "Licenc vásárlása",
  "payment.upgrade_banner_fit":
    "A kiválasztott fájlok ({size}) meghaladják az ingyenes korlátot ({limit}). Oldd fel a(z) {tier} ({price}) csomagot ehhez a drophoz.",
  "payment.upgrade_banner_generic":
    "A kiválasztott fájlok ({size}) meghaladják az ingyenes korlátot ({limit}). Vásárolj egyszer használatos licencet a korlát növeléséhez.",
  "payment.modal.title": "Egyszer használatos licenc vásárlása",
  "payment.modal.subtitle":
    "Nincs szükség fiókra vagy e-mailre. Minden licenc egy nagyobb méretű vagy hosszabb lejáratú titkosított dropot old fel.",
  "payment.modal.close_aria": "Bezárás",
  "payment.modal.tier_meta": "Legfeljebb {size}, {days} napos megőrzés",
  "payment.modal.continue": "Tovább a fizetéshez",
  "payment.modal.creating": "Számla létrehozása...",
  "payment.modal.waiting": "Várakozás a fizetés megerősítésére...",
  "payment.modal.open_checkout": "Fizetési oldal megnyitása",
  "payment.modal.cancel": "Mégse",
  "payment.modal.ready_title":
    "Fizetés megerősítve. Az egyszer használatos licenced elkészült.",
  "payment.modal.use_license": "Licenc használata",
  "payment.modal.copy_license": "Licenc másolása",
  "payment.modal.error_load": "Nem sikerült betölteni a csomagokat. Próbáld újra.",
  "payment.modal.error_checkout": "Nem sikerült elindítani a fizetést. Próbáld újra.",
  "payment.modal.error_expired": "Ez a fizetési megbízás lejárt.",
  "payment.modal.error_poll": "Nem sikerült ellenőrizni a fizetés állapotát. Próbáld újra.",
  "payment.buy_credits_btn": "Kvóta vásárlása",
  "payment.modal.title_credits": "Vakaláírt kvóta vásárlása",
  "payment.modal.subtitle_credits":
    "Nincs szükség fiókra vagy e-mailre. A kvóta 256 MiB (0,25 GiB) lépésekben kerül levonásra (<= 30 nap; 31–90 napra 2×), és kriptográfiailag összekapcsolhatatlan.",
  "payment.modal.tier_meta_credits": "{gib} · legfeljebb {size}",
  "payment.modal.mint_title": "Fizetés megerősítve. Verd ki a vakaláírt kvótakreditjeidet.",
  "payment.modal.mint_redirect_note":
    "Visszatértél a fizetésről. Visszaléphetsz az eredeti fülre, vagy itt helyben is kiverheted a krediteket.",
  "payment.modal.mint_btn": "Fizetés megerősítve — Kivonatolás és füzet letöltése",
  "payment.modal.mint_btn_redirect": "Kreditek kivonatolása itt",
  "payment.modal.minting": "Kreditek vakítása, aláírása és ellenőrzése...",
  "payment.modal.mint_done_title":
    "{gib} betöltve és használatra kész — nincs szükség beillesztésre.",
  "payment.modal.mint_done_hint":
    "A biztonsági mentés ({filename}) a Letöltések mappába került. Húzd bármikor a NullDrop ablakra a kvóta visszaállításához másik böngészőben vagy eszközön.",
  "payment.modal.mint_done_close": "Feltöltés indítása →",
  "payment.modal.mint_done_redownload": "Mentés letöltése újra",
  "payment.modal.error_already_minted":
    "Ezt a megbízást már kivonatolták egy másik fülön vagy munkamenetben. Ellenőrizd a letöltött .ndcredits füzetedet vagy térj vissza az eredeti fülre.",
  "payment.modal.error_mint":
    "Nem sikerült kivonatolni a krediteket. Az újrapróbálás biztonságosan ugyanazt a vakított kérést küldi el.",
  "payment.modal.error_epoch_mismatch":
    "Korszak-kulcs eltérés az árusító és a relay között (lehetséges kulcscímkézés). A kivonatolás megszakítva.",

  "send.credits.label": "Kvóta",
  "send.credits.buy_btn": "Kvóta vásárlása",
  "send.credits.balance": "{gib} elérhető",
  "send.credits.balance_empty": "Nincs betöltött kvóta",
  "send.credits.load_file": "Betöltés",
  "send.credits.open_inplace": "Fájl csatolása",
  "send.credits.clear": "Törlés",
  "send.credits.remember": "Kvóta megjegyzése ebben a böngészőben",
  "send.quota.advanced_summary": "Kód vagy régi licenc beillesztése",
  "send.credits.download_remaining": "{gib} füzet letöltése (.ndcredits)",
  "send.credits.save_inplace": "Füzet mentése helyben",
  "send.credits.saved_inplace": "Mentve",
  "send.credits.paste_placeholder": "Illessz be ndc1. füzetet vagy ndl1. licencet...",
  "send.credits.parse_error": "Érvénytelen kredittoken vagy füzetformátum.",
  "send.credits.cost_estimate": "Becsült költség: {gib} ({mult}× megőrzés)",
  "send.credits.cost_insufficient":
    "Kevés kvóta: {gib} ({mult}×) szükséges, {available} elérhető.",
  "send.credits.unpinned_conflict":
    "Két nem rögzített korszak-kulcs nem kombinálható a drop létrehozásakor; verj ki/tölts be azonos korszakú krediteket, vagy rögzíts előbb egy korszakot.",
  "send.credits.mutual_exclusion_license":
    "A kreditek és az egyszer használatos licenckódok kizárják egymást.",
  "send.credits.receipt_remaining": "Maradék kvóta: {gib}",
  "send.credits.credit_used_title": "Feltöltés leállítva: a kredit már felhasználva (403 CREDIT_USED)",
  "send.credits.credit_used_body":
    "Azonnal leállítva másik kredit kipróbálása nélkül. Az automatikus átugrás összekapcsolhatná ezt a dropot egy korábbival. Nyiss új Tor-áramkört az újrapróbálás előtt, vagy távolítsd el alább a felhasznált kreditet.",
  "send.credits.credit_used_skip_btn": "Felhasznált kredit eltávolítása és folytatás",
};
