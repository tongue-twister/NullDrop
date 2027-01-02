// German (Deutsch) UI strings for NullDrop web client.
// Typed against MessageKey from en.ts for compile-time key parity.

import type { MessageKey } from "./en";

export const de: Record<MessageKey, string> = {
  "brand.name": "NullDrop",
  "brand.home_aria": "NullDrop Startseite",

  "header.nav_aria": "Hauptnavigation",
  "header.tab.send": "Senden",
  "header.tab.receive": "Empfangen",
  "header.theme.to_dark": "Dunkel",
  "header.theme.to_light": "Hell",
  "header.theme.to_dark_aria": "Zum dunklen Design wechseln",
  "header.theme.to_light_aria": "Zum hellen Design wechseln",
  "header.language.toggle": "Sprache",
  "header.relay.unreachable": "nicht erreichbar",

  "clearnet.banner.text":
    "Dieses Relay läuft nicht über Tor. Es kann deine IP-Adresse sehen.",

  "unsupported.title": "Browser nicht unterstützt",
  "unsupported.text":
    "Diesem Browser fehlt die erforderliche Verschlüsselungsunterstützung. Verwende im Tor Browser die Sicherheitsstufe Standard (Safer und Safest deaktivieren erforderliche Funktionen).",

  "send.section_aria": "Datei senden",
  "send.title": "Senden",
  "send.subtitle":
    "Dateien werden in diesem Browser verschlüsselt. Das Relay speichert nur Chiffretext.",
  "send.mode.file": "Datei",
  "send.mode.text": "Text",
  "send.text.label": "Geheimer Inhalt",
  "send.text.placeholder":
    "Füge das Geheimnis hier ein. Es wird vor dem Hochladen im Browser verschlüsselt.",
  "send.text.name_label": "Dateiname (im Drop verschlüsselt)",
  "send.text.counter": "{chars} Zeichen ({size})",
  "send.diceware.button": "Starke Passphrase generieren",
  "send.diceware.entropy": "{bits} Bit Entropie",
  "send.drop_overlay.text": "Dateien überall ablegen zum Verschlüsseln",
  "send.dropzone.aria": "Dateien zum Verschlüsseln und Hochladen auswählen oder ablegen",
  "send.dropzone.input_aria": "Dateien auswählen",
  "send.dropzone.title": "Keine Dateien bereit. Ablegen oder auswählen.",
  "send.dropzone.hint":
    "Mehrere Dateien zum Bündeln ablegen oder einfügen (Ctrl+V / Cmd+V).",
  "send.file.remove_aria": "Ausgewählte Datei entfernen",
  "send.multifile.label": "{count} Dateien ausgewählt",
  "send.multifile.total": "{size} gesamt",
  "send.multifile.remove": "Entfernen",
  "send.multifile.add_more": "Hinzufügen",
  "send.multifile.clear_all": "Alle leeren",
  "send.multifile.license_notice":
    "Dieses Relay erfordert einen Lizenzcode. Mehrfach-Uploads benötigen eine Lizenz pro Datei; sende Dateien einzeln.",
  "send.multifile.cap_notice":
    "Es werden nur die ersten {max} Dateien verarbeitet. Sende den Rest in einem weiteren Paket.",
  "send.multifile.uploading_item": "Lade hoch {current}/{total}: {name}",
  "send.license.label": "Lizenzcode",
  "send.license.placeholder.required": "Erforderlich: Lizenzcode einfügen",
  "send.license.placeholder.optional":
    "Optional: Lizenzcode für größere Dateien oder längere Aufbewahrung einfügen",
  "send.ttl.label": "Aufbewahrungsdauer",
  "send.ttl.default": "Standard (kostenlos)",
  "send.ttl.days": "{n} Tage",
  "send.password.label": "Passwort (optional)",
  "send.password.placeholder": "Leer lassen für ungeschützten Link",
  "send.password.toggle.show": "Anzeigen",
  "send.password.toggle.hide": "Verbergen",
  "send.password.toggle.show_aria": "Passwort anzeigen",
  "send.password.toggle.hide_aria": "Passwort verbergen",
  "send.omit_filename.label": "Dateiname aus verschlüsselten Metadaten weglassen",
  "send.button.encrypt": "Verschlüsseln und hochladen",
  "send.button.cancel": "Upload abbrechen",
  "send.keep_open": "Lass diesen Tab geöffnet, bis der Upload abgeschlossen ist.",

  "send.receipt.file": "Datei",
  "send.receipt.size": "Größe",
  "send.receipt.expires": "Läuft ab",
  "send.receipt.unnamed": "unbenannt",
  "send.receipt.bundle": "{count} Dateien (Paket)",

  "split_url.sent_to_relay": "an Relay gesendet",
  "split_url.never_sent": "nie an Relay gesendet",
  "split_url.password_locked": "passwortgeschützter Schlüssel",
  "split_url.redacted": "[nur im Arbeitsspeicher]",
  "split_url.redacted_pw": "p1.[passwortgeschützt]",

  "send.success.title": "Quittung",
  "send.success.url_aria": "Freigabe-URL",
  "send.success.copy_aria": "Freigabe-URL kopieren",
  "send.success.copy_link": "Link kopieren",
  "send.success.copy_cli": "CLI kopieren",
  "send.success.copy_cli_aria": "CLI-Empfangsbefehl kopieren",
  "send.success.copy": "Kopieren",
  "send.success.copied": "Kopiert",
  "send.success.show_qr": "QR anzeigen",
  "send.success.hide_qr": "QR ausblenden",
  "send.success.qr_scan_hint": "Zum Öffnen auf dem Mobilgerät scannen",
  "send.success.qr_pw_caption": "Passwort ist nicht im QR enthalten",
  "send.success.password_warning":
    "Passwortgeschützter Link. Teile das Passwort getrennt mit. Bei Verlust kann die Datei nicht entschlüsselt werden.",
  "send.success.copy_password": "Passwort kopieren",
  "send.success.download_qr": "QR laden (SVG)",
  "send.success.download_qr_aria": "QR-Code als SVG herunterladen",
  "send.success.send_another": "Weitere Datei senden",
  "send.success.title_multi": "Quittungen",
  "send.success.hint_multi": "Jede Datei ist ein eigener Einmal-Drop.",
  "send.success.copy_all": "Alle Links kopieren",
  "send.success.copy_all_copied": "Alle kopiert",

  "send.pause.title": "Upload unterbrochen",
  "send.pause.text":
    "Prüfe deine Verbindung und setze fort, oder brich ab, um den Upload zu verwerfen.",
  "send.pause.resume": "Upload fortsetzen",
  "send.pause.cancel": "Abbrechen",
  "send.pause.reloading":
    "Neuladen oder Schließen dieses Tabs verwirft den Fortschritt. Die CLI unterstützt Fortsetzen nach Neustarts.",

  "send.result.file_row": "{filename} ({size})",
  "send.result.row_ok": "Hochgeladen",
  "send.result.row_error": "Fehlgeschlagen",
  "send.result.row_copy": "Link kopieren",
  "send.result.row_qr": "QR anzeigen",

  "send.warning.title": "Dieser Link funktioniert nur, solange dieses Relay läuft",
  "send.warning.text":
    "Wenn das Relay stoppt, ist dieser Link erst nach einem Neustart vor Ablauf wieder erreichbar.",
  "send.warning.expiry_prefix": "Drop läuft ab: ",
  "send.warning.options_title":
    "Damit der Link nach dem Schließen dieses Fensters erreichbar bleibt:",
  "send.warning.label_bg": "Hintergrund:",
  "send.warning.label_docker": "Empfohlen (übersteht Neustarts):",
  "send.warning.more_prefix": "Vollständige Anleitung: ",
  "send.expiry.days_hours": "in {d}T {h}Std",
  "send.expiry.hours_mins": "in {h}Std {m}Min",

  "receive_info.aria": "Empfangshinweise",
  "receive_info.title": "Empfangen",
  "receive_info.text":
    "Öffne einen NullDrop-Link (/d/<id>#<key>), um eine Datei lokal zu entschlüsseln und herunterzuladen.",
  "receive_info.input_label": "NullDrop-Link einfügen",
  "receive_info.input_placeholder": "https://.../d/<id>#<key>",
  "receive_info.open": "Öffnen",
  "receive_info.error.invalid": "Gib einen gültigen NullDrop-Link (/d/<id>#<key>) ein.",
  "receive_info.error.cross_origin":
    "Dieser Link gehört zu einem anderen Relay. Öffne ihn direkt in der Adressleiste des Browsers.",
  "receive_info.back": "Zurück zu Senden",

  "receive.section_aria": "Datei empfangen",
  "receive.title": "Empfangen",
  "receive.subtitle":
    "Dateien werden in diesem Browser verschlüsselt. Das Relay speichert nur Chiffretext.",
  "receive.manifest.file": "Datei",
  "receive.manifest.protection": "Schutz",
  "receive.manifest.lifecycle": "Lebenszyklus",
  "receive.manifest.protection_plain": "AES-256-GCM",
  "receive.manifest.protection_pw": "AES-256-GCM, passwortgeschützt (Argon2id)",
  "receive.manifest.lifecycle_val":
    "Nach einem erfolgreichen Abruf vom Relay unwiederbringlich gelöscht",
  "receive.password_prompt": "Passwort erforderlich, um den Schlüssel zu entsperren.",
  "receive.password.note": "Ein falsches Passwort macht diesen Link nicht ungültig.",
  "receive.password.label": "Passwort",
  "receive.button.unlock": "Entsperren",
  "receive.password.status": "Schlüssel wird abgeleitet (Argon2id m=64 MiB, t=3, p=4)...",
  "receive.password.error":
    "Ungültiges Passwort oder beschädigter Link. Der Link ist weiterhin intakt.",
  "receive.saveas.label": "Speichern unter",
  "receive.saveas.hint": "Nur lokaler Dateiname, wird nie an das Relay gesendet.",
  "receive.button.claim": "Entsperren und herunterladen",
  "receive.warning.claimed":
    "Drop abgerufen. Lade diesen Tab nicht neu, bis der Download abgeschlossen ist.",
  "receive.warning.large_file":
    "Diese Datei ist groß. Für beste Ergebnisse nutze die CLI (nulldrop receive) oder Chrome/Edge. Dieser Browser puffert die Datei im Arbeitsspeicher.",
  "receive.success.saved": "Datei gespeichert. Dieser Link ist nun ungültig.",
  "receive.success.saved_unconfirmed":
    "Datei gespeichert. Sofortige Löschung nicht bestätigt; dieser Link läuft am {ts} ab.",
  "receive.success.bundle_ready":
    "Paket entschlüsselt ({count} Dateien). Dieser Link ist nun ungültig.",
  "receive.success.bundle_ready_unconfirmed":
    "Paket entschlüsselt ({count} Dateien). Sofortige Löschung nicht bestätigt; dieser Link läuft am {ts} ab.",
  "receive.bundle.summary": "{count} Dateien, {size} gesamt",
  "receive.bundle.col_file": "Datei",
  "receive.bundle.col_size": "Größe",
  "receive.bundle.download": "Herunterladen",
  "receive.bundle.saved": "Gespeichert",
  "receive.bundle.download_all": "Alle herunterladen",
  "receive.success.copy_hash_aria": "SHA-256-Hash kopieren",
  "receive.success.send_another": "Datei senden",
  "receive.view_as_text": "Als Text anzeigen",
  "receive.text_preview.copy": "Text kopieren",

  "crypto.engine.webcrypto": "WebCrypto AES-256-GCM",
  "crypto.engine.wasm": "WASM AES-256-GCM",

  "progress.initializing": "Verschlüsselung wird initialisiert...",
  "progress.pow_request": "Proof-of-Work-Aufgabe wird angefordert...",
  "progress.pow_solving": "Proof-of-Work wird gelöst (Schwierigkeit {n})...",
  "progress.pow_retrying": "Proof-of-Work abgelaufen, versuche erneut...",
  "progress.creating_drop": "Drop wird erstellt...",
  "progress.deriving_pw": "Schlüssel wird abgeleitet (Argon2id m=64 MiB, t=3, p=4)...",
  "progress.claiming": "Drop wird abgerufen...",
  "progress.cancelled": "Upload abgebrochen.",
  "progress.rate_limited_retry": "Ratenlimit erreicht. Erneuter Versuch in {s}s...",
  "progress.transient_retry": "Vorübergehender Relay-Fehler ({status}). Erneuter Versuch...",
  "progress.network_retry": "Netzwerkfehler. Erneuter Versuch...",

  "error.invalid_link": "Dieser Drop-Link ist ungültig.",
  "error.missing_key": "Der Entschlüsselungsschlüssel fehlt in diesem Link.",
  "error.malformed_key": "Der Entschlüsselungsschlüssel in diesem Link ist fehlerhaft.",
  "error.unsupported_version": "Nicht unterstützte Link-Version.",
  "error.fragment_detail": "Öffne den vollständigen Link einschließlich des #-Fragments.",
  "error.reload_link_detail": "Öffne den ursprünglichen Freigabe-Link erneut.",
  "error.expired": "Dieser Drop ist nicht mehr verfügbar.",
  "error.expired_detail": "Er wurde bereits abgerufen, gelöscht oder ist abgelaufen.",
  "error.not_ready": "Der Upload läuft noch.",
  "error.not_ready_detail":
    "Warte einige Sekunden, bis der Absender fertig ist, und versuche es erneut.",
  "error.rate_limited": "Zu viele Anfragen. Bitte warten und erneut versuchen.",
  "error.rate_limited_secs":
    "Zu viele Anfragen. Warte {seconds} Sekunden und versuche es erneut.",
  "error.rate_limited_detail":
    "Warte vor dem nächsten Versuch oder nutze Tor für eine andere Exit-IP.",
  "error.too_large": "Die Datei überschreitet das Größenlimit des Relays.",
  "error.too_large_detail":
    "Bitte den Betreiber, NULLDROP_MAX_DROP_BYTES zu erhöhen, oder verwende eine Lizenz mit höherem Limit.",
  "error.storage_full":
    "Der Relay-Speicher ist voll. Versuche es später erneut oder nutze ein anderes Relay.",
  "error.storage_full_detail": "Das Festplattenkontingent des Relays ist erschöpft.",
  "error.upload_interrupted": "Upload unterbrochen. Starte einen neuen Drop.",
  "error.upload_interrupted_detail": "Der Upload-Status wurde unterbrochen.",
  "error.pow_failed": "Proof-of-Work-Prüfung fehlgeschlagen. Erneut versuchen.",
  "error.pow_failed_detail":
    "Wiederholte Fehler können auf eine falsche Systemuhr hindeuten.",
  "error.license_required":
    "Dieses Relay erfordert einen Lizenzcode. Gib oben eine Lizenz ein oder nutze ein kostenloses Relay.",
  "error.license_required_detail":
    "Gib oben deinen Lizenzcode ein oder nutze ein kostenloses Relay.",
  "error.license_invalid": "Der Lizenzcode ist ungültig oder fehlerhaft.",
  "error.license_invalid_detail":
    "Prüfe, ob die gesamte ndl1....-Zeichenkette vollständig eingefügt wurde.",
  "error.license_expired": "Der Lizenzcode ist abgelaufen.",
  "error.license_expired_detail": "Fordere eine neue Lizenz beim Betreiber an.",
  "error.license_not_yet_valid": "Der Lizenzcode ist noch nicht gültig.",
  "error.license_not_yet_valid_detail": "Prüfe deine Systemuhr.",
  "error.license_used": "Dieser Lizenzcode wurde bereits verwendet.",
  "error.license_used_detail":
    "Jede Lizenz ist nur einmal gültig. Fordere eine neue beim Betreiber an.",
  "error.credit_used": "Dieses Kontingent-Guthaben wurde bereits ausgegeben.",
  "error.credit_used_detail":
    "Ohne automatisches Überspringen gestoppt, um Drop-Verknüpfung zu verhindern. Öffne einen neuen Tor-Circuit und entferne den verbrauchten Credit vor dem erneuten Versuch.",
  "error.credit_invalid": "Kontingent-Credit ist ungültig oder fehlerhaft.",
  "error.credit_invalid_detail":
    "Prüfe, ob das ndc1.-Token oder das .ndcredits-Passbook unbeschädigt ist.",
  "error.credit_expired": "Die Epoche des Kontingent-Credits ist abgelaufen.",
  "error.credit_expired_detail":
    "Credits sind ab Beginn ihres Epochenmonats 90 Tage lang gültig.",
  "error.credit_limit_exceeded": "Drop überschreitet das maximale Credit-Größenlimit des Relays.",
  "error.credit_limit_exceeded_detail":
    "Wähle eine kleinere Datei oder teile sie in mehrere Drops auf.",
  "error.epoch_unknown": "Der Epochenschlüssel des Credits ist auf diesem Relay nicht gepinnt.",
  "error.epoch_unknown_detail":
    "Füge die Zeile # epoch_cert:<kid>:<cert> aus deinem .ndcredits-Passbook hinzu.",
  "error.epoch_cert_invalid": "Das Epochenzertifikat ist ungültig oder nicht vertrauenswürdig.",
  "error.epoch_cert_invalid_detail":
    "Das Relay hat die Signatur oder den Fingerabdruck des Epochenzertifikats abgelehnt.",
  "error.insufficient_credits": "Nicht genügend Kontingent-Credits geladen.",
  "error.insufficient_credits_detail":
    "Lade weitere .ndcredits oder kaufe ein Credit-Paket vor dem Hochladen.",
  "error.network": "Netzwerkfehler. Prüfe deine Verbindung und versuche es erneut.",
  "error.network_detail": "Das Relay konnte nicht erreicht werden.",
  "error.relay": "Relay-Fehler. Bitte erneut versuchen.",
  "error.relay_detail":
    "Prüfe deine Verbindung und versuche es erneut, falls der Drop noch nicht abgelaufen ist.",
  "error.retry": "Erneut versuchen.",
  "error.decryption_failed": "Entschlüsselung fehlgeschlagen.",
  "error.decryption_failed_detail":
    "Prüfe das Passwort und ob der vollständige Link inkl. #p1. oder Schlüsselfragment unversehrt ist.",
  "error.newer_version": "Neuere NullDrop-Version erforderlich.",
  "error.newer_version_detail":
    "Dieser Drop wurde mit einer neueren NullDrop-Version erstellt. Bitte aktualisiere zum Entschlüsseln.",
  "error.text_empty": "Gib zuerst einen Text zum Verschlüsseln ein.",
  "error.text_too_large":
    "Der Text ist zu groß ({size}). Nutze stattdessen eine Datei oder erhöhe das Relay-Limit.",
  "error.bundle_invalid_filename": "Ungültiger Dateiname im Paket: {name}",
  "error.bundle_invalid_filename_detail":
    "Benenne die Datei in einen gültigen, nicht leeren Namen ohne reservierte Namen oder verbotene Zeichen um.",
  "error.bundle_duplicate_filename": "Doppelter Dateiname im Paket: {name}",
  "error.bundle_duplicate_filename_detail":
    "Alle Dateien in einem Paket müssen eindeutige Namen haben (Groß-/Kleinschreibung ignoriert).",
  "error.bundle_metadata_too_large":
    "Paket-Metadaten überschreiten das 4-KiB-Limit; sende weniger Dateien oder kürzere Dateinamen.",
  "error.bundle_metadata_too_large_detail":
    "Reduziere die Anzahl der Dateien oder kürze die Dateinamen und versuche es erneut.",
  "error.bundle_invalid_manifest": "Paket-Manifest ist ungültig oder beschädigt.",
  "error.bundle_invalid_manifest_detail":
    "Die entschlüsselten Paket-Metadaten haben die Prüfung nicht bestanden. Es wurden keine Dateien freigegeben.",

  "footer.a3_label": "Hinweis zum Bedrohungsmodell (A3):",
  "footer.a3_text":
    " Ein globaler passiver Beobachter, der Absender und Empfänger überwacht, kann Verkehrszeiten korrelieren. Tor erhöht die Kosten dafür, löst das Problem aber nicht.",
  "footer.font_licenses": "Schriftlizenzen (SIL OFL 1.1)",
  "footer.docs_link": "Dokumentation",
  "footer.status_transparency": "Status & Transparenz",

  "send.success.share_link": "Teilen",
  "send.success.revoke_btn": "Jetzt vernichten / widerrufen",
  "send.success.revoke_confirm": "Erneut klicken zum endgültigen Löschen",
  "send.success.revoked_notice":
    "Drop dauerhaft vom Relay gelöscht. Dieser Link ist nicht mehr gültig.",

  "status.modal.title": "Relay-Status & Epochentransparenz",
  "status.modal.subtitle":
    "Öffentliche Zero-PII-Relay-Metadaten und aktive monatliche RSA-2048-Epochenschlüssel-Fingerabdrücke zur unabhängigen Anti-Key-Tagging-Prüfung.",
  "status.modal.loading": "Lade Relay-Status...",
  "status.modal.version": "Version",
  "status.modal.uptime": "Laufzeit",
  "status.modal.credits": "Blind-Credits",
  "status.modal.credits_on": "Aktiviert",
  "status.modal.credits_off": "Deaktiviert",
  "status.modal.no_epochs": "Noch keine aktiven monatlichen Epochenschlüssel gepinnt.",
  "status.modal.epoch_label": "Epoche",
  "status.modal.copy_fp": "SHA-256 kopieren",
  "status.modal.error": "Relay-Status konnte nicht geladen werden. Bitte erneut versuchen.",

  "admin.auth.title": "Admin-Authentifizierung",
  "admin.auth.label": "Admin-Token",
  "admin.auth.unlock": "Entsperren",
  "admin.auth.lock": "Sperren / Token löschen",

  "payment.header_btn": "Upgrade",
  "payment.buy_license_btn": "Lizenz kaufen",
  "payment.upgrade_btn": "Lizenz kaufen",
  "payment.upgrade_banner_fit":
    "Ausgewählte Dateien ({size}) überschreiten das kostenlose Limit ({limit}). Schalte {tier} ({price}) für diesen Drop frei.",
  "payment.upgrade_banner_generic":
    "Ausgewählte Dateien ({size}) überschreiten das kostenlose Limit ({limit}). Kaufe eine Einmal-Lizenz für ein höheres Limit.",
  "payment.modal.title": "Einmal-Lizenz kaufen",
  "payment.modal.subtitle":
    "Kein Konto und keine E-Mail erforderlich. Jede Lizenz schaltet einen größeren oder länger gespeicherten verschlüsselten Drop frei.",
  "payment.modal.close_aria": "Schließen",
  "payment.modal.tier_meta": "Bis zu {size}, {days} Tage Aufbewahrung",
  "payment.modal.continue": "Weiter zur Zahlung",
  "payment.modal.creating": "Rechnung wird erstellt...",
  "payment.modal.waiting": "Warte auf Zahlungsbestätigung...",
  "payment.modal.open_checkout": "Zahlungsseite öffnen",
  "payment.modal.cancel": "Abbrechen",
  "payment.modal.ready_title":
    "Zahlung bestätigt. Deine Einmal-Lizenz ist bereit.",
  "payment.modal.use_license": "Diese Lizenz verwenden",
  "payment.modal.copy_license": "Lizenz kopieren",
  "payment.modal.error_load": "Tarife konnten nicht geladen werden. Bitte erneut versuchen.",
  "payment.modal.error_checkout": "Zahlung konnte nicht gestartet werden. Bitte erneut versuchen.",
  "payment.modal.error_expired": "Dieser Zahlungsauftrag ist abgelaufen.",
  "payment.modal.error_poll": "Zahlungsstatus konnte nicht geprüft werden. Bitte erneut versuchen.",
  "payment.buy_credits_btn": "Kontingent kaufen",
  "payment.modal.title_credits": "Blind-signiertes Kontingent kaufen",
  "payment.modal.subtitle_credits":
    "Kein Konto, keine E-Mail nötig. Kontingent wird in 256-MiB-Schritten (0,25 GiB) abgerechnet (<= 30 T.; 2× für 31–90 T.) und ist kryptografisch nicht verknüpfbar.",
  "payment.modal.tier_meta_credits": "{gib} · bis zu {size}",
  "payment.modal.mint_title": "Zahlung bestätigt. Präge deine blind-signierten Kontingent-Credits.",
  "payment.modal.mint_redirect_note":
    "Vom Checkout zurückgekehrt. Du kannst zu deinem ursprünglichen Tab zurückkehren oder die Credits direkt hier prägen.",
  "payment.modal.mint_btn": "Zahlung bestätigt — Prägen & Passbook herunterladen",
  "payment.modal.mint_btn_redirect": "Credits hier prägen",
  "payment.modal.minting": "Credits werden verblendet, geprägt und geprüft...",
  "payment.modal.mint_done_title":
    "{gib} geladen und einsatzbereit — kein Einfügen nötig.",
  "payment.modal.mint_done_hint":
    "Ein Backup-Passbook ({filename}) wurde im Ordner Downloads gespeichert. Ziehe es jederzeit auf NullDrop, um das Kontingent in einem anderen Browser oder Gerät wiederherzustellen.",
  "payment.modal.mint_done_close": "Upload starten →",
  "payment.modal.mint_done_redownload": "Backup erneut herunterladen",
  "payment.modal.error_already_minted":
    "Dieser Auftrag wurde bereits in einem anderen Tab oder einer anderen Sitzung geprägt. Prüfe dein heruntergeladenes .ndcredits-Passbook oder kehre zum ursprünglichen Tab zurück.",
  "payment.modal.error_mint":
    "Credits konnten nicht geprägt werden. Erneutes Versuchen sendet sicher dieselbe verblendete Anfrage.",
  "payment.modal.error_epoch_mismatch":
    "Epochenschlüssel-Abweichung zwischen Verkäufer und Relay (mögliches Key-Tagging). Prägung abgebrochen.",

  "send.credits.label": "Kontingent",
  "send.credits.buy_btn": "Kontingent kaufen",
  "send.credits.balance": "{gib} verfügbar",
  "send.credits.balance_empty": "Kein Kontingent geladen",
  "send.credits.load_file": "Laden",
  "send.credits.open_inplace": "Datei verknüpfen",
  "send.credits.clear": "Leeren",
  "send.credits.remember": "Kontingent in diesem Browser merken",
  "send.quota.advanced_summary": "Code oder Legacy-Lizenz einfügen",
  "send.credits.download_remaining": "{gib}-Passbook (.ndcredits) herunterladen",
  "send.credits.save_inplace": "Passbook direkt speichern",
  "send.credits.saved_inplace": "Gespeichert",
  "send.credits.paste_placeholder": "ndc1.-Passbook oder ndl1.-Lizenz einfügen...",
  "send.credits.parse_error": "Ungültiges Credit-Token oder Passbook-Format.",
  "send.credits.cost_estimate": "Geschätzte Kosten: {gib} ({mult}× Aufbewahrung)",
  "send.credits.cost_insufficient":
    "Zu wenig Kontingent: {gib} ({mult}×) benötigt, {available} vorhanden.",
  "send.credits.unpinned_conflict":
    "Zwei ungepinnte Epochenschlüssel können bei der Drop-Erstellung nicht kombiniert werden; präge/lade Credits derselben Epoche oder pinne zuerst eine Epoche.",
  "send.credits.mutual_exclusion_license":
    "Credits und Einmal-Lizenzcodes schließen sich gegenseitig aus.",
  "send.credits.receipt_remaining": "Verbleibendes Kontingent: {gib}",
  "send.credits.credit_used_title": "Upload gestoppt: Credit bereits verbraucht (403 CREDIT_USED)",
  "send.credits.credit_used_body":
    "Sofort ohne weiteren Credit-Versuch gestoppt. Automatisches Überspringen könnte diesen Drop mit einem früheren verknüpfen. Öffne einen neuen Tor-Circuit vor dem nächsten Versuch oder entferne den verbrauchten Credit unten explizit.",
  "send.credits.credit_used_skip_btn": "Verbrauchten Credit entfernen & fortfahren",
};
