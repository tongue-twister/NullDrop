// Hindi (हिन्दी) UI strings for NullDrop web client.
// Typed against MessageKey from en.ts for compile-time key parity.

import type { MessageKey } from "./en";

export const hi: Record<MessageKey, string> = {
  "brand.name": "NullDrop",
  "brand.home_aria": "NullDrop होम",

  "header.nav_aria": "मुख्य नेविगेशन",
  "header.tab.send": "भेजें",
  "header.tab.receive": "प्राप्त करें",
  "header.theme.to_dark": "डार्क",
  "header.theme.to_light": "लाइट",
  "header.theme.to_dark_aria": "डार्क थीम पर स्विच करें",
  "header.theme.to_light_aria": "लाइट थीम पर स्विच करें",
  "header.language.toggle": "भाषा",
  "header.relay.unreachable": "अनुपलब्ध",

  "clearnet.banner.text":
    "यह रिले Tor पर नहीं है। यह आपका IP पता देख सकता है।",

  "unsupported.title": "ब्राउज़र समर्थित नहीं है",
  "unsupported.text":
    "इस ब्राउज़र में आवश्यक एन्क्रिप्शन समर्थन नहीं है। Tor Browser में Standard सुरक्षा स्तर चुनें (Safer और Safest आवश्यक ब्राउज़र सुविधाएँ बंद कर देते हैं)।",

  "send.section_aria": "फ़ाइल भेजें",
  "send.title": "भेजें",
  "send.subtitle":
    "फ़ाइलें इसी ब्राउज़र में एन्क्रिप्ट होती हैं। रिले केवल सिफरटेक्स्ट सहेजता है।",
  "send.mode.file": "फ़ाइल",
  "send.mode.text": "टेक्स्ट",
  "send.text.label": "गोपनीय सामग्री",
  "send.text.placeholder":
    "अपना गोपनीय संदेश यहाँ पेस्ट करें। अपलोड से पहले यह आपके ब्राउज़र में एन्क्रिप्ट होगा।",
  "send.text.name_label": "फ़ाइल का नाम (ड्रॉप के अंदर एन्क्रिप्टेड)",
  "send.text.counter": "{chars} अक्षर ({size})",
  "send.diceware.button": "मज़बूत पासफ़्रेज़ बनाएँ",
  "send.diceware.entropy": "{bits} बिट एन्ट्रॉपी",
  "send.drop_overlay.text": "एन्क्रिप्ट करने के लिए फ़ाइलें कहीं भी छोड़ें",
  "send.dropzone.aria": "एन्क्रिप्ट और अपलोड करने के लिए फ़ाइलें चुनें या छोड़ें",
  "send.dropzone.input_aria": "फ़ाइलें चुनें",
  "send.dropzone.title": "कोई फ़ाइल नहीं चुनी गई। फ़ाइलें छोड़ें या चुनें।",
  "send.dropzone.hint":
    "बंडल करने के लिए कई फ़ाइलें छोड़ें, या पेस्ट करें (Ctrl+V / Cmd+V)।",
  "send.file.remove_aria": "चुनी गई फ़ाइल हटाएँ",
  "send.multifile.label": "{count} फ़ाइलें चुनी गईं",
  "send.multifile.total": "कुल {size}",
  "send.multifile.remove": "हटाएँ",
  "send.multifile.add_more": "और जोड़ें",
  "send.multifile.clear_all": "सभी हटाएँ",
  "send.multifile.license_notice":
    "इस रिले के लिए लाइसेंस कोड आवश्यक है। एक से अधिक फ़ाइलों के लिए प्रति फ़ाइल एक लाइसेंस चाहिए, इसलिए फ़ाइलें एक-एक करके भेजें।",
  "send.multifile.cap_notice":
    "केवल पहली {max} फ़ाइलें संसाधित की जाएँगी। बाकी फ़ाइलें दूसरे बैच में भेजें।",
  "send.multifile.uploading_item": "अपलोड हो रहा है {current}/{total}: {name}",
  "send.license.label": "लाइसेंस कोड",
  "send.license.placeholder.required": "आवश्यक: अपना लाइसेंस कोड पेस्ट करें",
  "send.license.placeholder.optional":
    "वैकल्पिक: बड़ी फ़ाइलों या अधिक अवधि के लिए लाइसेंस कोड पेस्ट करें",
  "send.ttl.label": "फ़ाइल रखने की अवधि",
  "send.ttl.default": "डिफ़ॉल्ट (निःशुल्क)",
  "send.ttl.days": "{n} दिन",
  "send.password.label": "पासवर्ड (वैकल्पिक)",
  "send.password.placeholder": "बिना पासवर्ड वाले लिंक के लिए खाली छोड़ें",
  "send.password.toggle.show": "दिखाएँ",
  "send.password.toggle.hide": "छिपाएँ",
  "send.password.toggle.show_aria": "पासवर्ड दिखाएँ",
  "send.password.toggle.hide_aria": "पासवर्ड छिपाएँ",
  "send.omit_filename.label": "एन्क्रिप्टेड मेटाडेटा से फ़ाइल नाम हटाएँ",
  "send.button.encrypt": "एन्क्रिप्ट और अपलोड करें",
  "send.button.cancel": "अपलोड रद्द करें",
  "send.keep_open": "अपलोड पूरा होने तक इस टैब को खुला रखें।",

  "send.receipt.file": "फ़ाइल",
  "send.receipt.size": "आकार",
  "send.receipt.expires": "समाप्ति",
  "send.receipt.unnamed": "अनाम",
  "send.receipt.bundle": "{count} फ़ाइलें (बंडल)",

  "split_url.sent_to_relay": "रिले को भेजा गया",
  "split_url.never_sent": "रिले को कभी नहीं भेजा जाता",
  "split_url.password_locked": "पासवर्ड-लॉक कुंजी",
  "split_url.redacted": "[केवल मेमोरी में]",
  "split_url.redacted_pw": "p1.[पासवर्ड से लॉक]",

  "send.success.title": "रसीद",
  "send.success.url_aria": "शेयर URL",
  "send.success.copy_aria": "शेयर URL कॉपी करें",
  "send.success.copy_link": "लिंक कॉपी करें",
  "send.success.copy_cli": "CLI कॉपी करें",
  "send.success.copy_cli_aria": "CLI डाउनलोड कमांड कॉपी करें",
  "send.success.copy": "कॉपी करें",
  "send.success.copied": "कॉपी किया गया",
  "send.success.show_qr": "QR दिखाएँ",
  "send.success.hide_qr": "QR छिपाएँ",
  "send.success.qr_scan_hint": "मोबाइल पर खोलने के लिए स्कैन करें",
  "send.success.qr_pw_caption": "QR में पासवर्ड शामिल नहीं है",
  "send.success.password_warning":
    "पासवर्ड से सुरक्षित लिंक। पासवर्ड अलग माध्यम से साझा करें। खो जाने पर फ़ाइल डिक्रिप्ट नहीं की जा सकती।",
  "send.success.copy_password": "पासवर्ड कॉपी करें",
  "send.success.download_qr": "QR डाउनलोड करें (SVG)",
  "send.success.download_qr_aria": "QR कोड को SVG के रूप में डाउनलोड करें",
  "send.success.send_another": "दूसरी फ़ाइल भेजें",
  "send.success.title_multi": "रसीदें",
  "send.success.hint_multi": "प्रत्येक फ़ाइल एक स्वतंत्र एक-बार का ड्रॉप है।",
  "send.success.copy_all": "सभी लिंक कॉपी करें",
  "send.success.copy_all_copied": "सभी कॉपी किए गए",

  "send.pause.title": "अपलोड बाधित हुआ",
  "send.pause.text":
    "अपना कनेक्शन जाँचें और फिर से शुरू करें, या इस अपलोड को रद्द करें।",
  "send.pause.resume": "अपलोड जारी रखें",
  "send.pause.cancel": "रद्द करें",
  "send.pause.reloading":
    "इस टैब को रीलोड या बंद करने से अपलोड प्रगति समाप्त हो जाती है। CLI रीस्टार्ट के बाद भी रिज़्यूम का समर्थन करता है।",

  "send.result.file_row": "{filename} ({size})",
  "send.result.row_ok": "अपलोड हुआ",
  "send.result.row_error": "विफल",
  "send.result.row_copy": "लिंक कॉपी करें",
  "send.result.row_qr": "QR दिखाएँ",

  "send.warning.title": "यह लिंक केवल तब तक काम करता है जब तक यह रिले चल रहा है",
  "send.warning.text":
    "यदि रिले बंद हो जाता है, तो समाप्ति से पहले दोबारा शुरू होने तक यह लिंक उपलब्ध नहीं होगा।",
  "send.warning.expiry_prefix": "ड्रॉप समाप्त होगा: ",
  "send.warning.options_title":
    "इस विंडो को बंद करने के बाद भी लिंक चालू रखने के लिए:",
  "send.warning.label_bg": "बैकग्राउंड:",
  "send.warning.label_docker": "अनुशंसित (रीबूट के बाद भी चलता है):",
  "send.warning.more_prefix": "पूर्ण सेटअप: ",
  "send.expiry.days_hours": "{d} दिन {h} घंटे में",
  "send.expiry.hours_mins": "{h} घंटे {m} मिनट में",

  "receive_info.aria": "प्राप्त करने के निर्देश",
  "receive_info.title": "प्राप्त करें",
  "receive_info.text":
    "फ़ाइल को स्थानीय रूप से डिक्रिप्ट और डाउनलोड करने के लिए NullDrop लिंक (/d/<id>#<key>) खोलें।",
  "receive_info.input_label": "NullDrop लिंक पेस्ट करें",
  "receive_info.input_placeholder": "https://.../d/<id>#<key>",
  "receive_info.open": "खोलें",
  "receive_info.error.invalid": "एक मान्य NullDrop लिंक (/d/<id>#<key>) दर्ज करें।",
  "receive_info.error.cross_origin":
    "यह लिंक किसी अन्य रिले का है। इसे सीधे अपने ब्राउज़र के एड्रेस बार में खोलें।",
  "receive_info.back": "भेजने पर वापस जाएँ",

  "receive.section_aria": "फ़ाइल प्राप्त करें",
  "receive.title": "प्राप्त करें",
  "receive.subtitle":
    "फ़ाइलें इसी ब्राउज़र में एन्क्रिप्ट होती हैं। रिले केवल सिफरटेक्स्ट सहेजता है।",
  "receive.manifest.file": "फ़ाइल",
  "receive.manifest.protection": "सुरक्षा",
  "receive.manifest.lifecycle": "जीवनचक्र",
  "receive.manifest.protection_plain": "AES-256-GCM",
  "receive.manifest.protection_pw": "AES-256-GCM, पासवर्ड से सुरक्षित (Argon2id)",
  "receive.manifest.lifecycle_val":
    "एक सफल डाउनलोड के बाद रिले से पुनर्प्राप्त नहीं किया जा सकता",
  "receive.password_prompt": "कुंजी खोलने के लिए पासवर्ड आवश्यक है।",
  "receive.password.note": "गलत पासवर्ड से यह लिंक नष्ट नहीं होता।",
  "receive.password.label": "पासवर्ड",
  "receive.button.unlock": "अनलॉक करें",
  "receive.password.status": "कुंजी निकाली जा रही है (Argon2id m=64 MiB, t=3, p=4)...",
  "receive.password.error":
    "अमान्य पासवर्ड या क्षतिग्रस्त लिंक। लिंक अभी भी सुरक्षित है।",
  "receive.saveas.label": "इस नाम से सहेजें",
  "receive.saveas.hint": "केवल स्थानीय फ़ाइल नाम, रिले को कभी नहीं भेजा जाता।",
  "receive.button.claim": "अनलॉक और डाउनलोड करें",
  "receive.warning.claimed":
    "ड्रॉप क्लेम हो गया। डाउनलोड पूरा होने तक इस टैब को रीलोड न करें।",
  "receive.warning.large_file":
    "यह फ़ाइल बड़ी है। बेहतर परिणाम के लिए CLI (nulldrop receive) या Chrome/Edge का उपयोग करें। यह ब्राउज़र फ़ाइल को मेमोरी में बफर करता है।",
  "receive.success.saved": "फ़ाइल सहेजी गई। यह लिंक अब निष्क्रिय है।",
  "receive.success.saved_unconfirmed":
    "फ़ाइल सहेजी गई। तत्काल हटाने की पुष्टि नहीं हो सकी; यह लिंक {ts} पर समाप्त होगा।",
  "receive.success.bundle_ready":
    "बंडल डिक्रिप्ट हो गया ({count} फ़ाइलें)। यह लिंक अब निष्क्रिय है।",
  "receive.success.bundle_ready_unconfirmed":
    "बंडल डिक्रिप्ट हो गया ({count} फ़ाइलें)। तत्काल हटाने की पुष्टि नहीं हो सकी; यह लिंक {ts} पर समाप्त होगा।",
  "receive.bundle.summary": "{count} फ़ाइलें, कुल {size}",
  "receive.bundle.col_file": "फ़ाइल",
  "receive.bundle.col_size": "आकार",
  "receive.bundle.download": "डाउनलोड",
  "receive.bundle.saved": "सहेजा गया",
  "receive.bundle.download_all": "सभी डाउनलोड करें",
  "receive.success.copy_hash_aria": "SHA-256 हैश कॉपी करें",
  "receive.success.send_another": "फ़ाइल भेजें",
  "receive.view_as_text": "टेक्स्ट के रूप में देखें",
  "receive.text_preview.copy": "टेक्स्ट कॉपी करें",

  "crypto.engine.webcrypto": "WebCrypto AES-256-GCM",
  "crypto.engine.wasm": "WASM AES-256-GCM",

  "progress.initializing": "एन्क्रिप्शन प्रारंभ हो रहा है...",
  "progress.pow_request": "प्रूफ़-ऑफ़-वर्क चुनौती का अनुरोध किया जा रहा है...",
  "progress.pow_solving": "प्रूफ़-ऑफ़-वर्क हल किया जा रहा है (कठिनाई {n})...",
  "progress.pow_retrying": "प्रूफ़-ऑफ़-वर्क समाप्त हुआ, एक बार पुनः प्रयास किया जा रहा है...",
  "progress.creating_drop": "ड्रॉप बनाया जा रहा है...",
  "progress.deriving_pw": "कुंजी निकाली जा रही है (Argon2id m=64 MiB, t=3, p=4)...",
  "progress.claiming": "ड्रॉप प्राप्त किया जा रहा है...",
  "progress.cancelled": "अपलोड रद्द किया गया।",
  "progress.rate_limited_retry": "दर सीमित। {s} सेकंड में पुनः प्रयास...",
  "progress.transient_retry": "अस्थायी रिले त्रुटि ({status})। पुनः प्रयास...",
  "progress.network_retry": "नेटवर्क त्रुटि। पुनः प्रयास...",

  "error.invalid_link": "यह ड्रॉप लिंक अमान्य है।",
  "error.missing_key": "इस लिंक में डिक्रिप्शन कुंजी गायब है।",
  "error.malformed_key": "इस लिंक में डिक्रिप्शन कुंजी विकृत है।",
  "error.unsupported_version": "असमर्थित लिंक संस्करण।",
  "error.fragment_detail": "# फ़्रैगमेंट सहित पूरा लिंक खोलें।",
  "error.reload_link_detail": "पुनः प्रयास करने के लिए मूल शेयर लिंक फिर से खोलें।",
  "error.expired": "यह ड्रॉप अब उपलब्ध नहीं है।",
  "error.expired_detail": "इसे पहले ही डाउनलोड कर लिया गया है, हटा दिया गया है या इसकी अवधि समाप्त हो गई है।",
  "error.not_ready": "अपलोड अभी जारी है।",
  "error.not_ready_detail": "भेजने वाले के पूरा करने के लिए कुछ सेकंड प्रतीक्षा करें और पुनः प्रयास करें।",
  "error.rate_limited": "बहुत अधिक अनुरोध। प्रतीक्षा करें और पुनः प्रयास करें।",
  "error.rate_limited_secs": "बहुत अधिक अनुरोध। {seconds} सेकंड प्रतीक्षा करें और पुनः प्रयास करें।",
  "error.rate_limited_detail": "पुनः प्रयास करने से पहले प्रतीक्षा करें, या अपना एग्ज़िट IP बदलने के लिए Tor का उपयोग करें।",
  "error.too_large": "फ़ाइल रिले के आकार की सीमा से अधिक है।",
  "error.too_large_detail":
    "रिले ऑपरेटर से NULLDROP_MAX_DROP_BYTES बढ़ाने को कहें, या अधिक सीमा वाले लाइसेंस का उपयोग करें।",
  "error.storage_full": "रिले का स्टोरेज भरा हुआ है। बाद में प्रयास करें या किसी अन्य रिले का उपयोग करें।",
  "error.storage_full_detail": "रिले डिस्क कोटा भर गया है।",
  "error.upload_interrupted": "अपलोड बाधित हुआ। नया ड्रॉप शुरू करें।",
  "error.upload_interrupted_detail": "अपलोड स्थिति बाधित हो गई।",
  "error.pow_failed": "प्रूफ़-ऑफ़-वर्क सत्यापन विफल। पुनः प्रयास करें।",
  "error.pow_failed_detail": "लगातार विफलता सिस्टम घड़ी की त्रुटि का संकेत हो सकती है।",
  "error.license_required":
    "इस रिले के लिए लाइसेंस कोड आवश्यक है। ऊपर लाइसेंस दर्ज करें, या निःशुल्क रिले का उपयोग करें।",
  "error.license_required_detail": "ऊपर अपना लाइसेंस कोड दर्ज करें या निःशुल्क रिले का उपयोग करें।",
  "error.license_invalid": "लाइसेंस कोड अमान्य या विकृत है।",
  "error.license_invalid_detail": "जाँचें कि पूरा ndl1.... कोड बिना कटे पेस्ट किया गया है।",
  "error.license_expired": "लाइसेंस कोड समाप्त हो गया है।",
  "error.license_expired_detail": "ऑपरेटर से नया लाइसेंस अनुरोध करें।",
  "error.license_not_yet_valid": "लाइसेंस कोड अभी मान्य नहीं है।",
  "error.license_not_yet_valid_detail": "अपनी सिस्टम घड़ी जाँचें।",
  "error.license_used": "यह लाइसेंस कोड पहले ही उपयोग किया जा चुका है।",
  "error.license_used_detail": "प्रत्येक लाइसेंस केवल एक बार उपयोग के लिए है। ऑपरेटर से नया लाइसेंस लें।",
  "error.credit_used": "कोटा क्रेडिट पहले ही खर्च हो चुका है।",
  "error.credit_used_detail":
    "क्रॉस-ड्रॉप लिंकिंग से बचने के लिए ऑटो-स्किप किए बिना रोक दिया गया। पुनः प्रयास से पहले नया Tor सर्किट लें और खर्च किया गया क्रेडिट हटाएँ।",
  "error.credit_invalid": "कोटा क्रेडिट अमान्य या विकृत है।",
  "error.credit_invalid_detail": "जाँचें कि ndc1. क्रेडिट टोकन या .ndcredits पासबुक क्षतिग्रस्त नहीं है।",
  "error.credit_expired": "कोटा क्रेडिट युग समाप्त हो गया है।",
  "error.credit_expired_detail": "क्रेडिट अपने युग माह की शुरुआत से 90 दिनों तक मान्य रहते हैं।",
  "error.credit_limit_exceeded": "ड्रॉप रिले की अधिकतम क्रेडिट आकार सीमा से अधिक है।",
  "error.credit_limit_exceeded_detail": "छोटी फ़ाइल चुनें या एकाधिक ड्रॉप में विभाजित करें।",
  "error.epoch_unknown": "इस रिले पर क्रेडिट युग कुंजी पिन नहीं है।",
  "error.epoch_unknown_detail": "अपनी .ndcredits पासबुक से # epoch_cert:<kid>:<cert> पंक्ति शामिल करें।",
  "error.epoch_cert_invalid": "युग प्रमाणपत्र अमान्य या अविश्वसनीय है।",
  "error.epoch_cert_invalid_detail": "रिले ने युग प्रमाणपत्र हस्ताक्षर या कुंजी फ़िंगरप्रिंट अस्वीकार कर दिया।",
  "error.insufficient_credits": "पर्याप्त कोटा क्रेडिट लोड नहीं हैं।",
  "error.insufficient_credits_detail": "अपलोड करने से पहले अधिक .ndcredits लोड करें या क्रेडिट पैक खरीदें।",
  "error.network": "नेटवर्क त्रुटि। अपना कनेक्शन जाँचें और पुनः प्रयास करें।",
  "error.network_detail": "रिले से संपर्क नहीं हो सका।",
  "error.relay": "रिले त्रुटि। पुनः प्रयास करें।",
  "error.relay_detail": "अपना कनेक्शन जाँचें और यदि ड्रॉप समाप्त नहीं हुआ है तो पुनः प्रयास करें।",
  "error.retry": "पुनः प्रयास करें।",
  "error.decryption_failed": "डिक्रिप्शन विफल हुआ।",
  "error.decryption_failed_detail":
    "पासवर्ड जाँचें और सुनिश्चित करें कि #p1. या कुंजी फ़्रैगमेंट सहित पूरा लिंक सही है।",
  "error.newer_version": "NullDrop का नया संस्करण आवश्यक है।",
  "error.newer_version_detail":
    "यह ड्रॉप NullDrop के नए संस्करण से बनाया गया है। डिक्रिप्ट करने के लिए कृपया अपडेट करें।",
  "error.text_empty": "एन्क्रिप्ट करने के लिए पहले कुछ टेक्स्ट लिखें।",
  "error.text_too_large":
    "टेक्स्ट सामग्री बहुत बड़ी है ({size})। इसके बजाय फ़ाइल का उपयोग करें, या रिले की आकार सीमा बढ़ाएँ।",
  "error.bundle_invalid_filename": "बंडल में अमान्य फ़ाइल नाम: {name}",
  "error.bundle_invalid_filename_detail":
    "फ़ाइल को आरक्षित नामों या निषिद्ध वर्णों के बिना मान्य गैर-रिक्त नाम दें।",
  "error.bundle_duplicate_filename": "बंडल में डुप्लिकेट फ़ाइल नाम: {name}",
  "error.bundle_duplicate_filename_detail":
    "बंडल की सभी फ़ाइलों के नाम अद्वितीय होने चाहिए (अपर/लोअर केस से स्वतंत्र)।",
  "error.bundle_metadata_too_large":
    "बंडल मेटाडेटा 4 KiB सीमा से अधिक है; कम फ़ाइलें या छोटे फ़ाइल नाम भेजें।",
  "error.bundle_metadata_too_large_detail":
    "फ़ाइलों की संख्या कम करें या उनके नाम छोटे करें और पुनः प्रयास करें।",
  "error.bundle_invalid_manifest": "बंडल मेनिफ़ेस्ट अमान्य या क्षतिग्रस्त है।",
  "error.bundle_invalid_manifest_detail":
    "डिक्रिप्टेड बंडल मेटाडेटा सत्यापन में विफल रहा। कोई फ़ाइल उजागर नहीं की गई।",

  "footer.a3_label": "खतरा मॉडल सूचना (A3):",
  "footer.a3_text":
    " भेजने वाले और प्राप्त करने वाले दोनों पर नज़र रखने वाला वैश्विक निष्क्रिय पर्यवेक्षक ट्रैफ़िक समय का सहसंबंध कर सकता है। Tor इसकी लागत बढ़ाता है, लेकिन इसे पूरी तरह हल नहीं करता।",
  "footer.font_licenses": "फ़ॉन्ट लाइसेंस (SIL OFL 1.1)",
  "footer.docs_link": "दस्तावेज़",
  "footer.status_transparency": "स्थिति और पारदर्शिता",

  "send.success.share_link": "साझा करें",
  "send.success.revoke_btn": "अभी नष्ट / रद्द करें",
  "send.success.revoke_confirm": "स्थायी रूप से हटाने के लिए फिर क्लिक करें",
  "send.success.revoked_notice":
    "ड्रॉप रिले से स्थायी रूप से हटा दिया गया है। यह लिंक अब मान्य नहीं है।",

  "status.modal.title": "रिले स्थिति और युग पारदर्शिता",
  "status.modal.subtitle":
    "स्वतंत्र एंटी-की-टैगिंग सत्यापन के लिए सार्वजनिक शून्य-PII रिले मेटाडेटा और सक्रिय मासिक RSA-2048 युग कुंजी फ़िंगरप्रिंट।",
  "status.modal.loading": "रिले स्थिति लोड हो रही है...",
  "status.modal.version": "संस्करण",
  "status.modal.uptime": "अपटाइम",
  "status.modal.credits": "ब्लाइंड क्रेडिट",
  "status.modal.credits_on": "सक्रिय",
  "status.modal.credits_off": "निष्क्रिय",
  "status.modal.no_epochs": "अभी कोई सक्रिय मासिक युग कुंजी पिन नहीं है।",
  "status.modal.epoch_label": "युग",
  "status.modal.copy_fp": "SHA-256 कॉपी करें",
  "status.modal.error": "रिले स्थिति लोड नहीं हो सकी। पुनः प्रयास करें।",

  "admin.auth.title": "एडमिन प्रमाणीकरण",
  "admin.auth.label": "एडमिन टोकन",
  "admin.auth.unlock": "अनलॉक करें",
  "admin.auth.lock": "लॉक / टोकन साफ़ करें",

  "payment.header_btn": "अपग्रेड",
  "payment.buy_license_btn": "लाइसेंस खरीदें",
  "payment.upgrade_btn": "लाइसेंस खरीदें",
  "payment.upgrade_banner_fit":
    "चुनी गई फ़ाइलें ({size}) मुफ़्त सीमा ({limit}) से अधिक हैं। इस ड्रॉप के लिए {tier} ({price}) अनलॉक करें।",
  "payment.upgrade_banner_generic":
    "चुनी गई फ़ाइलें ({size}) मुफ़्त सीमा ({limit}) से अधिक हैं। सीमा बढ़ाने के लिए एकल-उपयोग लाइसेंस खरीदें।",
  "payment.modal.title": "एकल-उपयोग लाइसेंस खरीदें",
  "payment.modal.subtitle":
    "किसी खाते या ईमेल की आवश्यकता नहीं। प्रत्येक लाइसेंस एक बड़ा या अधिक अवधि वाला एन्क्रिप्टेड ड्रॉप अनलॉक करता है।",
  "payment.modal.close_aria": "बंद करें",
  "payment.modal.tier_meta": "{size} तक, {days} दिन अवधि",
  "payment.modal.continue": "भुगतान पर आगे बढ़ें",
  "payment.modal.creating": "इनवॉइस बनाया जा रहा है...",
  "payment.modal.waiting": "भुगतान पुष्टि की प्रतीक्षा है...",
  "payment.modal.open_checkout": "भुगतान पृष्ठ खोलें",
  "payment.modal.cancel": "रद्द करें",
  "payment.modal.ready_title":
    "भुगतान की पुष्टि हो गई। आपका एकल-उपयोग लाइसेंस तैयार है।",
  "payment.modal.use_license": "इस लाइसेंस का उपयोग करें",
  "payment.modal.copy_license": "लाइसेंस कॉपी करें",
  "payment.modal.error_load": "भुगतान विकल्प लोड नहीं हो सके। पुनः प्रयास करें।",
  "payment.modal.error_checkout": "चेकआउट शुरू नहीं हो सका। पुनः प्रयास करें।",
  "payment.modal.error_expired": "यह भुगतान ऑर्डर समाप्त हो गया है।",
  "payment.modal.error_poll": "भुगतान स्थिति सत्यापित नहीं हो सकी। पुनः प्रयास करें।",
  "payment.buy_credits_btn": "कोटा खरीदें",
  "payment.modal.title_credits": "ब्लाइंड-हस्ताक्षरित कोटा खरीदें",
  "payment.modal.subtitle_credits":
    "किसी खाते या ईमेल की आवश्यकता नहीं। कोटा 256 MiB (0.25 GiB) इकाइयों में गिना जाता है (<= 30 दिन; 31–90 दिन के लिए 2×) और क्रिप्टोग्राफ़िक रूप से असंबद्ध है।",
  "payment.modal.tier_meta_credits": "{gib} · {size} तक",
  "payment.modal.mint_title": "भुगतान की पुष्टि हो गई। अपने ब्लाइंड-हस्ताक्षरित कोटा क्रेडिट मिंट करें।",
  "payment.modal.mint_redirect_note":
    "चेकआउट से वापस लौटे। आप अपने मूल टैब पर लौट सकते हैं या यहीं अपने क्रेडिट मिंट कर सकते हैं।",
  "payment.modal.mint_btn": "भुगतान की पुष्टि — मिंट करें व पासबुक डाउनलोड करें",
  "payment.modal.mint_btn_redirect": "यहीं क्रेडिट मिंट करें",
  "payment.modal.minting": "ब्लाइंडिंग, मिंटिंग और क्रेडिट सत्यापन जारी है...",
  "payment.modal.mint_done_title":
    "{gib} लोड हो गया और उपयोग के लिए तैयार है — पेस्ट करने की ज़रूरत नहीं।",
  "payment.modal.mint_done_hint":
    "बैकअप पासबुक ({filename}) आपके Downloads फ़ोल्डर में सहेजी गई है। किसी अन्य ब्राउज़र या डिवाइस पर कोटा बहाल करने के लिए इसे कभी भी NullDrop पर ड्रैग करें।",
  "payment.modal.mint_done_close": "अपलोड शुरू करें →",
  "payment.modal.mint_done_redownload": "बैकअप फिर से डाउनलोड करें",
  "payment.modal.error_already_minted":
    "यह ऑर्डर किसी अन्य टैब या सत्र में पहले ही मिंट हो चुका है। अपनी डाउनलोड की गई .ndcredits पासबुक देखें या मूल टैब पर जाएँ।",
  "payment.modal.error_mint":
    "कोटा क्रेडिट मिंट नहीं हो सके। पुनः प्रयास करने से वही ब्लाइंडेड अनुरोध सुरक्षित रूप से भेजा जाएगा।",
  "payment.modal.error_epoch_mismatch":
    "वेंडिंग और रिले के बीच युग कुंजी बेमेल (संभावित की-टैगिंग)। मिंटिंग रद्द की गई।",

  "send.credits.label": "कोटा",
  "send.credits.buy_btn": "कोटा खरीदें",
  "send.credits.balance": "{gib} उपलब्ध",
  "send.credits.balance_empty": "कोई कोटा लोड नहीं",
  "send.credits.load_file": "लोड करें",
  "send.credits.open_inplace": "फ़ाइल लिंक करें",
  "send.credits.clear": "साफ़ करें",
  "send.credits.remember": "इस ब्राउज़र में कोटा याद रखें",
  "send.quota.advanced_summary": "कोड या पुराना लाइसेंस पेस्ट करें",
  "send.credits.download_remaining": "{gib} पासबुक (.ndcredits) डाउनलोड करें",
  "send.credits.save_inplace": "पासबुक यहीं सहेजें",
  "send.credits.saved_inplace": "सहेजा गया",
  "send.credits.paste_placeholder": "ndc1. पासबुक या ndl1. लाइसेंस पेस्ट करें...",
  "send.credits.parse_error": "क्रेडिट टोकन या पासबुक प्रारूप अमान्य है।",
  "send.credits.cost_estimate": "अनुमानित लागत: {gib} ({mult}× अवधि)",
  "send.credits.cost_insufficient":
    "अपर्याप्त कोटा: {gib} ({mult}×) आवश्यक, {available} उपलब्ध।",
  "send.credits.unpinned_conflict":
    "प्रारंभिक ड्रॉप निर्माण में दो अनपिन युग कुंजियाँ नहीं मिलाई जा सकतीं; समान युग क्रेडिट मिंट/लोड करें या पहले एक युग पिन करें।",
  "send.credits.mutual_exclusion_license":
    "क्रेडिट और एकल-उपयोग लाइसेंस कोड परस्पर अनन्य हैं।",
  "send.credits.receipt_remaining": "शेष कोटा: {gib}",
  "send.credits.credit_used_title": "अपलोड रोका गया: क्रेडिट पहले ही खर्च (403 CREDIT_USED)",
  "send.credits.credit_used_body":
    "अन्य क्रेडिट आज़माए बिना तुरंत रोका गया। ऑटो-स्किप करने से यह ड्रॉप पिछले ड्रॉप से जुड़ सकता है। पुनः प्रयास से पहले नया Tor सर्किट खोलें, या नीचे खर्च क्रेडिट हटाएँ।",
  "send.credits.credit_used_skip_btn": "खर्च क्रेडिट हटाएँ और जारी रखें",
};
