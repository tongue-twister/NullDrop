// Spanish (Español) UI strings for NullDrop web client.
// Typed against MessageKey from en.ts for compile-time key parity.

import type { MessageKey } from "./en";

export const es: Record<MessageKey, string> = {
  "brand.name": "NullDrop",
  "brand.home_aria": "Inicio de NullDrop",

  "header.nav_aria": "Navegación principal",
  "header.tab.send": "Enviar",
  "header.tab.receive": "Recibir",
  "header.theme.to_dark": "Oscuro",
  "header.theme.to_light": "Claro",
  "header.theme.to_dark_aria": "Cambiar a tema oscuro",
  "header.theme.to_light_aria": "Cambiar a tema claro",
  "header.language.toggle": "Idioma",
  "header.relay.unreachable": "inaccesible",

  "clearnet.banner.text":
    "Este relé no usa Tor. Puede ver tu dirección IP.",

  "unsupported.title": "Navegador no compatible",
  "unsupported.text":
    "Este navegador carece del soporte de cifrado necesario. En Tor Browser, usa el nivel de seguridad Standard (Safer y Safest desactivan funciones necesarias del navegador).",

  "send.section_aria": "Enviar un archivo",
  "send.title": "Enviar",
  "send.subtitle":
    "Los archivos se cifran en este navegador. El relé solo almacena texto cifrado.",
  "send.mode.file": "Archivo",
  "send.mode.text": "Texto",
  "send.text.label": "Contenido secreto",
  "send.text.placeholder":
    "Pega el secreto aquí. Se cifra en tu navegador antes de subirlo.",
  "send.text.name_label": "Nombre de archivo (cifrado dentro del envío)",
  "send.text.counter": "{chars} caracteres ({size})",
  "send.diceware.button": "Generar frase de contraseña segura",
  "send.diceware.entropy": "{bits} bits de entropía",
  "send.drop_overlay.text": "Suelta archivos en cualquier lugar para cifrar",
  "send.dropzone.aria": "Elige o arrastra archivos para cifrar y subir",
  "send.dropzone.input_aria": "Elegir archivos",
  "send.dropzone.title": "Sin archivos preparados. Arrastra o selecciona.",
  "send.dropzone.hint":
    "Arrastra varios archivos para agruparlos, o pega (Ctrl+V / Cmd+V).",
  "send.file.remove_aria": "Quitar archivo seleccionado",
  "send.multifile.label": "{count} archivos seleccionados",
  "send.multifile.total": "{size} en total",
  "send.multifile.remove": "Quitar",
  "send.multifile.add_more": "Añadir archivos",
  "send.multifile.clear_all": "Borrar todo",
  "send.multifile.license_notice":
    "Este relé requiere un código de licencia. Los envíos múltiples requieren una licencia por archivo; envíalos uno por uno.",
  "send.multifile.cap_notice":
    "Solo se procesarán los primeros {max} archivos. Envía el resto en otro lote.",
  "send.multifile.uploading_item": "Subiendo {current}/{total}: {name}",
  "send.license.label": "Código de licencia",
  "send.license.placeholder.required": "Obligatorio: pega tu licencia",
  "send.license.placeholder.optional":
    "Opcional: pega una licencia para archivos más grandes o mayor retención",
  "send.ttl.label": "Retención del envío",
  "send.ttl.default": "Predeterminado (nivel gratuito)",
  "send.ttl.days": "{n} días",
  "send.password.label": "Contraseña (opcional)",
  "send.password.placeholder": "Déjalo vacío para un enlace sin contraseña",
  "send.password.toggle.show": "Mostrar",
  "send.password.toggle.hide": "Ocultar",
  "send.password.toggle.show_aria": "Mostrar contraseña",
  "send.password.toggle.hide_aria": "Ocultar contraseña",
  "send.omit_filename.label": "Omitir el nombre de archivo de los metadatos cifrados",
  "send.button.encrypt": "Cifrar y subir",
  "send.button.cancel": "Cancelar subida",
  "send.keep_open": "Mantén esta pestaña abierta hasta que termine la subida.",

  "send.receipt.file": "Archivo",
  "send.receipt.size": "Tamaño",
  "send.receipt.expires": "Caduca",
  "send.receipt.unnamed": "sin nombre",
  "send.receipt.bundle": "{count} archivos (paquete)",

  "split_url.sent_to_relay": "enviado al relé",
  "split_url.never_sent": "nunca enviado al relé",
  "split_url.password_locked": "clave protegida con contraseña",
  "split_url.redacted": "[solo en memoria]",
  "split_url.redacted_pw": "p1.[protegido con contraseña]",

  "send.success.title": "Recibo",
  "send.success.url_aria": "URL para compartir",
  "send.success.copy_aria": "Copiar URL para compartir",
  "send.success.copy_link": "Copiar enlace",
  "send.success.copy_cli": "Copiar CLI",
  "send.success.copy_cli_aria": "Copiar comando CLI de recepción",
  "send.success.copy": "Copiar",
  "send.success.copied": "Copiado",
  "send.success.show_qr": "Mostrar QR",
  "send.success.hide_qr": "Ocultar QR",
  "send.success.qr_scan_hint": "Escanea para abrir en el móvil",
  "send.success.qr_pw_caption": "La contraseña no está incluida en el QR",
  "send.success.password_warning":
    "Enlace protegido con contraseña. Comparte la contraseña por separado. Si se pierde, el archivo no podrá descifrarse.",
  "send.success.copy_password": "Copiar contraseña",
  "send.success.download_qr": "Descargar QR (SVG)",
  "send.success.download_qr_aria": "Descargar código QR como SVG",
  "send.success.send_another": "Enviar otro archivo",
  "send.success.title_multi": "Recibos",
  "send.success.hint_multi": "Cada archivo es un envío independiente de un solo uso.",
  "send.success.copy_all": "Copiar todos los enlaces",
  "send.success.copy_all_copied": "Todos copiados",

  "send.pause.title": "Subida interrumpida",
  "send.pause.text":
    "Comprueba tu conexión y reanuda, o cancela para descartar esta subida.",
  "send.pause.resume": "Reanudar subida",
  "send.pause.cancel": "Cancelar",
  "send.pause.reloading":
    "Recargar o cerrar esta pestaña descarta el progreso. La CLI permite reanudar tras reinicios.",

  "send.result.file_row": "{filename} ({size})",
  "send.result.row_ok": "Subido",
  "send.result.row_error": "Error",
  "send.result.row_copy": "Copiar enlace",
  "send.result.row_qr": "Mostrar QR",

  "send.warning.title": "Este enlace solo funciona mientras este relé esté en marcha",
  "send.warning.text":
    "Si el relé se detiene, el enlace no estará disponible hasta que vuelva a iniciarse antes de caducar.",
  "send.warning.expiry_prefix": "El envío caduca: ",
  "send.warning.options_title":
    "Para mantener el enlace disponible tras cerrar esta ventana:",
  "send.warning.label_bg": "Segundo plano:",
  "send.warning.label_docker": "Recomendado (sobrevive a reinicios):",
  "send.warning.more_prefix": "Guía completa: ",
  "send.expiry.days_hours": "en {d}d {h}h",
  "send.expiry.hours_mins": "en {h}h {m}m",

  "receive_info.aria": "Instrucciones para recibir",
  "receive_info.title": "Recibir",
  "receive_info.text":
    "Abre un enlace de NullDrop (/d/<id>#<key>) para descifrar y descargar un archivo localmente.",
  "receive_info.input_label": "Pega un enlace de NullDrop",
  "receive_info.input_placeholder": "https://.../d/<id>#<key>",
  "receive_info.open": "Abrir",
  "receive_info.error.invalid": "Introduce un enlace de NullDrop válido (/d/<id>#<key>).",
  "receive_info.error.cross_origin":
    "Este enlace pertenece a otro relé. Ábrelo directamente en la barra de direcciones del navegador.",
  "receive_info.back": "Volver a Enviar",

  "receive.section_aria": "Recibir un archivo",
  "receive.title": "Recibir",
  "receive.subtitle":
    "Los archivos se cifran en este navegador. El relé solo almacena texto cifrado.",
  "receive.manifest.file": "Archivo",
  "receive.manifest.protection": "Protección",
  "receive.manifest.lifecycle": "Ciclo de vida",
  "receive.manifest.protection_plain": "AES-256-GCM",
  "receive.manifest.protection_pw": "AES-256-GCM, protegido con contraseña (Argon2id)",
  "receive.manifest.lifecycle_val":
    "Irrecuperable del relé tras una descarga exitosa",
  "receive.password_prompt": "Se requiere contraseña para desbloquear la clave.",
  "receive.password.note": "Una contraseña incorrecta no quema este enlace.",
  "receive.password.label": "Contraseña",
  "receive.button.unlock": "Desbloquear",
  "receive.password.status": "Derivando clave (Argon2id m=64 MiB, t=3, p=4)...",
  "receive.password.error":
    "Contraseña no válida o enlace dañado. El enlace sigue intacto.",
  "receive.saveas.label": "Guardar como",
  "receive.saveas.hint": "Solo nombre local, nunca se envía al relé.",
  "receive.button.claim": "Desbloquear y descargar",
  "receive.warning.claimed":
    "Envío reclamado. No recargues esta pestaña hasta que termine la descarga.",
  "receive.warning.large_file":
    "Este archivo es grande. Para mejores resultados, usa la CLI (nulldrop receive) o Chrome/Edge. Este navegador almacena el archivo en memoria.",
  "receive.success.saved": "Archivo guardado. Este enlace ya no es válido.",
  "receive.success.saved_unconfirmed":
    "Archivo guardado. No se pudo confirmar el borrado inmediato; este enlace caduca el {ts}.",
  "receive.success.bundle_ready":
    "Paquete descifrado ({count} archivos). Este enlace ya no es válido.",
  "receive.success.bundle_ready_unconfirmed":
    "Paquete descifrado ({count} archivos). No se pudo confirmar el borrado inmediato; este enlace caduca el {ts}.",
  "receive.bundle.summary": "{count} archivos, {size} en total",
  "receive.bundle.col_file": "Archivo",
  "receive.bundle.col_size": "Tamaño",
  "receive.bundle.download": "Descargar",
  "receive.bundle.saved": "Guardado",
  "receive.bundle.download_all": "Descargar todo",
  "receive.success.copy_hash_aria": "Copiar hash SHA-256",
  "receive.success.send_another": "Enviar un archivo",
  "receive.view_as_text": "Ver como texto",
  "receive.text_preview.copy": "Copiar texto",

  "crypto.engine.webcrypto": "WebCrypto AES-256-GCM",
  "crypto.engine.wasm": "WASM AES-256-GCM",

  "progress.initializing": "Inicializando cifrado...",
  "progress.pow_request": "Solicitando desafío de prueba de trabajo...",
  "progress.pow_solving": "Resolviendo prueba de trabajo (dificultad {n})...",
  "progress.pow_retrying": "Prueba de trabajo caducada, reintentando una vez...",
  "progress.creating_drop": "Creando envío...",
  "progress.deriving_pw": "Derivando clave (Argon2id m=64 MiB, t=3, p=4)...",
  "progress.claiming": "Reclamando envío...",
  "progress.cancelled": "Subida cancelada.",
  "progress.rate_limited_retry": "Límite de peticiones alcanzado. Reintentando en {s}s...",
  "progress.transient_retry": "Error temporal del relé ({status}). Reintentando...",
  "progress.network_retry": "Error de red. Reintentando...",

  "error.invalid_link": "Este enlace no es válido.",
  "error.missing_key": "Falta la clave de descifrado en este enlace.",
  "error.malformed_key": "La clave de descifrado de este enlace está mal formada.",
  "error.unsupported_version": "Versión de enlace no compatible.",
  "error.fragment_detail": "Abre el enlace completo incluyendo el fragmento #.",
  "error.reload_link_detail": "Vuelve a abrir el enlace original para reintentar.",
  "error.expired": "Este envío ya no está disponible.",
  "error.expired_detail": "Ya fue reclamado, eliminado o ha caducado.",
  "error.not_ready": "La subida sigue en curso.",
  "error.not_ready_detail":
    "Espera unos segundos a que termine el remitente e inténtalo de nuevo.",
  "error.rate_limited": "Demasiadas peticiones. Espera e inténtalo de nuevo.",
  "error.rate_limited_secs":
    "Demasiadas peticiones. Espera {seconds} segundos e inténtalo de nuevo.",
  "error.rate_limited_detail":
    "Espera antes de reintentar, o usa Tor para cambiar tu IP de salida.",
  "error.too_large": "El archivo supera el límite de tamaño del relé.",
  "error.too_large_detail":
    "Pide al operador del relé aumentar NULLDROP_MAX_DROP_BYTES o usa una licencia con mayor límite.",
  "error.storage_full":
    "El almacenamiento del relé está lleno. Inténtalo más tarde o usa otro relé.",
  "error.storage_full_detail": "La cuota de disco del relé está llena.",
  "error.upload_interrupted": "Subida interrumpida. Inicia un nuevo envío.",
  "error.upload_interrupted_detail": "El estado de subida fue interrumpido.",
  "error.pow_failed": "Falló la verificación de prueba de trabajo. Inténtalo de nuevo.",
  "error.pow_failed_detail":
    "Los fallos repetidos pueden indicar un desfase en el reloj del sistema.",
  "error.license_required":
    "Este relé requiere un código de licencia. Introduce una licencia arriba o usa un relé gratuito.",
  "error.license_required_detail":
    "Introduce tu código de licencia arriba o usa un relé gratuito.",
  "error.license_invalid": "El código de licencia no es válido o está mal formado.",
  "error.license_invalid_detail":
    "Comprueba que pegaste la cadena ndl1.... completa sin truncar.",
  "error.license_expired": "El código de licencia ha caducado.",
  "error.license_expired_detail": "Solicita una nueva licencia al operador.",
  "error.license_not_yet_valid": "El código de licencia aún no es válido.",
  "error.license_not_yet_valid_detail": "Comprueba el reloj de tu sistema.",
  "error.license_used": "Este código de licencia ya ha sido utilizado.",
  "error.license_used_detail":
    "Cada licencia es de un solo uso. Solicita una nueva al operador.",
  "error.credit_used": "Este crédito de cuota ya ha sido gastado.",
  "error.credit_used_detail":
    "Detenido sin saltar automáticamente para evitar correlación entre envíos. Abre un nuevo circuito Tor y retira el crédito gastado antes de reintentar.",
  "error.credit_invalid": "El crédito de cuota no es válido o está mal formado.",
  "error.credit_invalid_detail":
    "Comprueba que el token ndc1. o la libreta .ndcredits no estén dañados.",
  "error.credit_expired": "La época del crédito de cuota ha caducado.",
  "error.credit_expired_detail":
    "Los créditos son válidos durante 90 días desde el inicio de su mes de época.",
  "error.credit_limit_exceeded": "El envío supera el límite máximo de tamaño por créditos del relé.",
  "error.credit_limit_exceeded_detail":
    "Elige un archivo más pequeño o divídelo en varios envíos.",
  "error.epoch_unknown": "La clave de época del crédito no está fijada en este relé.",
  "error.epoch_unknown_detail":
    "Incluye la línea # epoch_cert:<kid>:<cert> de tu libreta .ndcredits.",
  "error.epoch_cert_invalid": "El certificado de época no es válido o no es fiable.",
  "error.epoch_cert_invalid_detail":
    "El relé rechazó la firma o huella del certificado de época.",
  "error.insufficient_credits": "No hay suficientes créditos de cuota cargados.",
  "error.insufficient_credits_detail":
    "Carga más .ndcredits o compra un paquete de créditos antes de subir.",
  "error.network": "Error de red. Comprueba tu conexión e inténtalo de nuevo.",
  "error.network_detail": "No se pudo contactar con el relé.",
  "error.relay": "Error del relé. Inténtalo de nuevo.",
  "error.relay_detail":
    "Verifica tu conexión e inténtalo de nuevo si el envío no ha caducado.",
  "error.retry": "Inténtalo de nuevo.",
  "error.decryption_failed": "Error al descifrar.",
  "error.decryption_failed_detail":
    "Comprueba la contraseña y que el enlace completo con #p1. o el fragmento de clave esté intacto.",
  "error.newer_version": "Se requiere una versión más reciente de NullDrop.",
  "error.newer_version_detail":
    "Este envío fue creado con una versión más reciente de NullDrop. Actualiza para descifrarlo.",
  "error.text_empty": "Introduce algún texto para cifrar primero.",
  "error.text_too_large":
    "El texto es demasiado grande ({size}). Usa un archivo o aumenta el límite del relé.",
  "error.bundle_invalid_filename": "Nombre de archivo no válido en el paquete: {name}",
  "error.bundle_invalid_filename_detail":
    "Renombra el archivo a un nombre válido sin nombres reservados ni caracteres prohibidos.",
  "error.bundle_duplicate_filename": "Nombre de archivo duplicado en el paquete: {name}",
  "error.bundle_duplicate_filename_detail":
    "Todos los archivos de un paquete deben tener nombres únicos (sin distinguir mayúsculas).",
  "error.bundle_metadata_too_large":
    "Los metadatos del paquete superan el límite de 4 KiB; envía menos archivos o nombres más cortos.",
  "error.bundle_metadata_too_large_detail":
    "Reduce el número de archivos o acorta sus nombres e inténtalo de nuevo.",
  "error.bundle_invalid_manifest": "El manifiesto del paquete no es válido o está dañado.",
  "error.bundle_invalid_manifest_detail":
    "Los metadatos descifrados del paquete fallaron la validación. No se expuso ningún archivo.",

  "footer.a3_label": "Aviso del modelo de amenazas (A3):",
  "footer.a3_text":
    " Un observador pasivo global que vigile al remitente y al destinatario puede correlacionar los tiempos del tráfico. Tor eleva el coste de la correlación, pero no la elimina.",
  "footer.font_licenses": "Licencias de fuentes (SIL OFL 1.1)",
  "footer.docs_link": "Documentación",
  "footer.status_transparency": "Estado y transparencia",

  "send.success.share_link": "Compartir",
  "send.success.revoke_btn": "Destruir / Revocar ahora",
  "send.success.revoke_confirm": "Haz clic otra vez para eliminar permanentemente",
  "send.success.revoked_notice":
    "Envío eliminado permanentemente del relé. Este enlace ya no es válido.",

  "status.modal.title": "Estado del relé y transparencia de épocas",
  "status.modal.subtitle":
    "Metadatos públicos sin PII del relé y huellas de claves RSA-2048 mensuales activas para verificación independiente contra etiquetado de claves.",
  "status.modal.loading": "Cargando estado del relé...",
  "status.modal.version": "Versión",
  "status.modal.uptime": "Tiempo activo",
  "status.modal.credits": "Créditos ciegos",
  "status.modal.credits_on": "Habilitados",
  "status.modal.credits_off": "Deshabilitados",
  "status.modal.no_epochs": "Aún no hay claves de época mensuales fijadas.",
  "status.modal.epoch_label": "Época",
  "status.modal.copy_fp": "Copiar SHA-256",
  "status.modal.error": "No se pudo cargar el estado del relé. Inténtalo de nuevo.",

  "admin.auth.title": "Autenticación de administrador",
  "admin.auth.label": "Token de administrador",
  "admin.auth.unlock": "Desbloquear",
  "admin.auth.lock": "Bloquear / Borrar token",

  "payment.header_btn": "Mejorar",
  "payment.buy_license_btn": "Comprar licencia",
  "payment.upgrade_btn": "Comprar licencia",
  "payment.upgrade_banner_fit":
    "Los archivos seleccionados ({size}) superan el límite gratuito ({limit}). Desbloquea {tier} ({price}) para este envío.",
  "payment.upgrade_banner_generic":
    "Los archivos seleccionados ({size}) superan el límite gratuito ({limit}). Compra una licencia de un solo uso para ampliar el límite.",
  "payment.modal.title": "Comprar licencia de un solo uso",
  "payment.modal.subtitle":
    "Sin cuenta ni correo electrónico. Cada licencia desbloquea un envío cifrado más grande o con mayor retención.",
  "payment.modal.close_aria": "Cerrar",
  "payment.modal.tier_meta": "Hasta {size}, {days} días de retención",
  "payment.modal.continue": "Continuar al pago",
  "payment.modal.creating": "Creando factura...",
  "payment.modal.waiting": "Esperando confirmación del pago...",
  "payment.modal.open_checkout": "Abrir página de pago",
  "payment.modal.cancel": "Cancelar",
  "payment.modal.ready_title":
    "Pago confirmado. Tu licencia de un solo uso está lista.",
  "payment.modal.use_license": "Usar esta licencia",
  "payment.modal.copy_license": "Copiar licencia",
  "payment.modal.error_load": "No se pudieron cargar los planes. Inténtalo de nuevo.",
  "payment.modal.error_checkout": "No se pudo iniciar el pago. Inténtalo de nuevo.",
  "payment.modal.error_expired": "Este pedido de pago ha caducado.",
  "payment.modal.error_poll": "No se pudo verificar el estado del pago. Inténtalo de nuevo.",
  "payment.buy_credits_btn": "Comprar cuota",
  "payment.modal.title_credits": "Comprar cuota con firma ciega",
  "payment.modal.subtitle_credits":
    "Sin cuenta ni correo electrónico. La cuota se calcula en incrementos de 256 MiB (0,25 GiB) (<= 30 días; 2× para 31–90 días) y es criptográficamente desvinculable.",
  "payment.modal.tier_meta_credits": "{gib} · hasta {size}",
  "payment.modal.mint_title": "Pago confirmado. Acuña tus créditos de cuota con firma ciega.",
  "payment.modal.mint_redirect_note":
    "Has vuelto desde el pago. Puedes volver a tu pestaña original o acuñar tus créditos directamente aquí.",
  "payment.modal.mint_btn": "Pago confirmado — Acuñar y descargar libreta",
  "payment.modal.mint_btn_redirect": "Acuñar créditos aquí",
  "payment.modal.minting": "Cegando, acuñando y verificando créditos...",
  "payment.modal.mint_done_title":
    "{gib} cargados y listos para usar — sin necesidad de pegar nada.",
  "payment.modal.mint_done_hint":
    "Se guardó una copia de seguridad ({filename}) en tu carpeta de Descargas. Arrástrala sobre NullDrop cuando quieras para restaurar la cuota en otro navegador o dispositivo.",
  "payment.modal.mint_done_close": "Empezar a subir →",
  "payment.modal.mint_done_redownload": "Descargar copia de nuevo",
  "payment.modal.error_already_minted":
    "Este pedido ya se acuñó en otra pestaña o sesión. Revisa tu archivo .ndcredits descargado o vuelve a la pestaña original.",
  "payment.modal.error_mint":
    "No se pudieron acuñar los créditos. Reintentar enviará exactamente la misma petición cegada de forma segura.",
  "payment.modal.error_epoch_mismatch":
    "Discrepancia de clave de época entre vending y relé (posible etiquetado de clave). Acuñación abortada.",

  "send.credits.label": "Cuota",
  "send.credits.buy_btn": "Comprar cuota",
  "send.credits.balance": "{gib} disponibles",
  "send.credits.balance_empty": "Sin cuota cargada",
  "send.credits.load_file": "Cargar",
  "send.credits.open_inplace": "Vincular archivo",
  "send.credits.clear": "Limpiar",
  "send.credits.remember": "Recordar cuota en este navegador",
  "send.quota.advanced_summary": "Pegar código o licencia clásica",
  "send.credits.download_remaining": "Descargar libreta de {gib} (.ndcredits)",
  "send.credits.save_inplace": "Guardar libreta en su lugar",
  "send.credits.saved_inplace": "Guardado",
  "send.credits.paste_placeholder": "Pega libreta ndc1. o licencia ndl1....",
  "send.credits.parse_error": "Formato de crédito o libreta no válido.",
  "send.credits.cost_estimate": "Coste estimado: {gib} ({mult}× retención)",
  "send.credits.cost_insufficient":
    "Cuota insuficiente: necesitas {gib} ({mult}×), tienes {available}.",
  "send.credits.unpinned_conflict":
    "No se pueden combinar dos claves de época sin fijar en la creación inicial; acuña o carga créditos de la misma época, o fija una época primero.",
  "send.credits.mutual_exclusion_license":
    "Los créditos y los códigos de licencia de un solo uso son mutuamente excluyentes.",
  "send.credits.receipt_remaining": "Cuota restante: {gib}",
  "send.credits.credit_used_title": "Subida detenida: crédito ya gastado (403 CREDIT_USED)",
  "send.credits.credit_used_body":
    "Detenido de inmediato sin probar otro crédito. Saltar automáticamente podría vincular este envío con uno anterior. Abre un circuito Tor nuevo antes de reintentar o retira el crédito gastado abajo.",
  "send.credits.credit_used_skip_btn": "Retirar crédito gastado y continuar",
};
