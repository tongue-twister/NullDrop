// French (Français) UI strings for NullDrop web client.
// Typed against MessageKey from en.ts for compile-time key parity.

import type { MessageKey } from "./en";

export const fr: Record<MessageKey, string> = {
  "brand.name": "NullDrop",
  "brand.home_aria": "Accueil NullDrop",

  "header.nav_aria": "Navigation principale",
  "header.tab.send": "Envoyer",
  "header.tab.receive": "Recevoir",
  "header.theme.to_dark": "Sombre",
  "header.theme.to_light": "Clair",
  "header.theme.to_dark_aria": "Passer au thème sombre",
  "header.theme.to_light_aria": "Passer au thème clair",
  "header.language.toggle": "Langue",
  "header.relay.unreachable": "injoignable",

  "clearnet.banner.text":
    "Ce relais ne passe pas par Tor. Il peut voir votre adresse IP.",

  "unsupported.title": "Navigateur non pris en charge",
  "unsupported.text":
    "Ce navigateur ne dispose pas du chiffrement requis. Dans Tor Browser, utilisez le niveau de sécurité Standard (Safer et Safest désactivent des fonctions nécessaires).",

  "send.section_aria": "Envoyer un fichier",
  "send.title": "Envoyer",
  "send.subtitle":
    "Les fichiers sont chiffrés dans ce navigateur. Le relais ne stocke que du texte chiffré.",
  "send.mode.file": "Fichier",
  "send.mode.text": "Texte",
  "send.text.label": "Contenu secret",
  "send.text.placeholder":
    "Collez votre secret ici. Il est chiffré dans votre navigateur avant l'envoi.",
  "send.text.name_label": "Nom du fichier (chiffré dans l'envoi)",
  "send.text.counter": "{chars} caractères ({size})",
  "send.diceware.button": "Générer une phrase secrète forte",
  "send.diceware.entropy": "{bits} bits d'entropie",
  "send.drop_overlay.text": "Déposez vos fichiers n'importe où pour chiffrer",
  "send.dropzone.aria": "Choisissez ou déposez des fichiers à chiffrer et envoyer",
  "send.dropzone.input_aria": "Choisir des fichiers",
  "send.dropzone.title": "Aucun fichier sélectionné. Déposez ou choisissez.",
  "send.dropzone.hint":
    "Déposez plusieurs fichiers pour les regrouper, ou collez (Ctrl+V / Cmd+V).",
  "send.file.remove_aria": "Retirer le fichier sélectionné",
  "send.multifile.label": "{count} fichiers sélectionnés",
  "send.multifile.total": "{size} au total",
  "send.multifile.remove": "Retirer",
  "send.multifile.add_more": "Ajouter",
  "send.multifile.clear_all": "Tout effacer",
  "send.multifile.license_notice":
    "Ce relais exige une licence. L'envoi multiple nécessite une licence par fichier ; envoyez-les un par un.",
  "send.multifile.cap_notice":
    "Seuls les {max} premiers fichiers seront traités. Envoyez le reste dans un autre lot.",
  "send.multifile.uploading_item": "Envoi {current}/{total} : {name}",
  "send.license.label": "Code de licence",
  "send.license.placeholder.required": "Requis : collez votre licence",
  "send.license.placeholder.optional":
    "Optionnel : collez une licence pour des fichiers plus volumineux ou une durée plus longue",
  "send.ttl.label": "Durée de conservation",
  "send.ttl.default": "Par défaut (offre gratuite)",
  "send.ttl.days": "{n} jours",
  "send.password.label": "Mot de passe (optionnel)",
  "send.password.placeholder": "Laissez vide pour un lien sans mot de passe",
  "send.password.toggle.show": "Afficher",
  "send.password.toggle.hide": "Masquer",
  "send.password.toggle.show_aria": "Afficher le mot de passe",
  "send.password.toggle.hide_aria": "Masquer le mot de passe",
  "send.omit_filename.label": "Omettre le nom du fichier des métadonnées chiffrées",
  "send.button.encrypt": "Chiffrer et envoyer",
  "send.button.cancel": "Annuler l'envoi",
  "send.keep_open": "Gardez cet onglet ouvert jusqu'à la fin de l'envoi.",

  "send.receipt.file": "Fichier",
  "send.receipt.size": "Taille",
  "send.receipt.expires": "Expire",
  "send.receipt.unnamed": "sans nom",
  "send.receipt.bundle": "{count} fichiers (lot)",

  "split_url.sent_to_relay": "envoyé au relais",
  "split_url.never_sent": "jamais envoyé au relais",
  "split_url.password_locked": "clé protégée par mot de passe",
  "split_url.redacted": "[conservé en mémoire]",
  "split_url.redacted_pw": "p1.[verrouillé par mot de passe]",

  "send.success.title": "Reçu",
  "send.success.url_aria": "URL de partage",
  "send.success.copy_aria": "Copier l'URL de partage",
  "send.success.copy_link": "Copier le lien",
  "send.success.copy_cli": "Copier CLI",
  "send.success.copy_cli_aria": "Copier la commande CLI de réception",
  "send.success.copy": "Copier",
  "send.success.copied": "Copié",
  "send.success.show_qr": "Afficher QR",
  "send.success.hide_qr": "Masquer QR",
  "send.success.qr_scan_hint": "Scannez pour ouvrir sur mobile",
  "send.success.qr_pw_caption": "Mot de passe non inclus dans le QR",
  "send.success.password_warning":
    "Lien protégé par mot de passe. Partagez le mot de passe séparément. S'il est perdu, le fichier ne pourra pas être déchiffré.",
  "send.success.copy_password": "Copier le mot de passe",
  "send.success.download_qr": "Télécharger QR (SVG)",
  "send.success.download_qr_aria": "Télécharger le code QR en SVG",
  "send.success.send_another": "Envoyer un autre fichier",
  "send.success.title_multi": "Reçus",
  "send.success.hint_multi": "Chaque fichier est un dépôt unique indépendant.",
  "send.success.copy_all": "Copier tous les liens",
  "send.success.copy_all_copied": "Tous copiés",

  "send.pause.title": "Envoi interrompu",
  "send.pause.text":
    "Vérifiez votre connexion et reprenez, ou annulez pour abandonner cet envoi.",
  "send.pause.resume": "Reprendre l'envoi",
  "send.pause.cancel": "Annuler",
  "send.pause.reloading":
    "Recharger ou fermer cet onglet perd la progression. La CLI permet de reprendre après redémarrage.",

  "send.result.file_row": "{filename} ({size})",
  "send.result.row_ok": "Envoyé",
  "send.result.row_error": "Échec",
  "send.result.row_copy": "Copier le lien",
  "send.result.row_qr": "Afficher QR",

  "send.warning.title": "Ce lien ne fonctionne que tant que ce relais tourne",
  "send.warning.text":
    "Si le relais s'arrête, le lien reste inaccessible jusqu'à son redémarrage avant expiration.",
  "send.warning.expiry_prefix": "Expiration du dépôt : ",
  "send.warning.options_title":
    "Pour garder le lien disponible après fermeture de cette fenêtre :",
  "send.warning.label_bg": "Arrière-plan :",
  "send.warning.label_docker": "Recommandé (survit au redémarrage) :",
  "send.warning.more_prefix": "Guide complet : ",
  "send.expiry.days_hours": "dans {d}j {h}h",
  "send.expiry.hours_mins": "dans {h}h {m}m",

  "receive_info.aria": "Instructions de réception",
  "receive_info.title": "Recevoir",
  "receive_info.text":
    "Ouvrez un lien NullDrop (/d/<id>#<key>) pour déchiffrer et télécharger un fichier localement.",
  "receive_info.input_label": "Coller un lien NullDrop",
  "receive_info.input_placeholder": "https://.../d/<id>#<key>",
  "receive_info.open": "Ouvrir",
  "receive_info.error.invalid": "Saisissez un lien NullDrop valide (/d/<id>#<key>).",
  "receive_info.error.cross_origin":
    "Ce lien appartient à un autre relais. Ouvrez-le directement dans la barre d'adresse du navigateur.",
  "receive_info.back": "Retour à l'envoi",

  "receive.section_aria": "Recevoir un fichier",
  "receive.title": "Recevoir",
  "receive.subtitle":
    "Les fichiers sont chiffrés dans ce navigateur. Le relais ne stocke que du texte chiffré.",
  "receive.manifest.file": "Fichier",
  "receive.manifest.protection": "Protection",
  "receive.manifest.lifecycle": "Cycle de vie",
  "receive.manifest.protection_plain": "AES-256-GCM",
  "receive.manifest.protection_pw": "AES-256-GCM, protégé par mot de passe (Argon2id)",
  "receive.manifest.lifecycle_val":
    "Irrécupérable sur le relais après un téléchargement réussi",
  "receive.password_prompt": "Mot de passe requis pour déverrouiller la clé.",
  "receive.password.note": "Un mauvais mot de passe ne détruit pas ce lien.",
  "receive.password.label": "Mot de passe",
  "receive.button.unlock": "Déverrouiller",
  "receive.password.status": "Dérivation de la clé (Argon2id m=64 MiB, t=3, p=4)...",
  "receive.password.error":
    "Mot de passe invalide ou lien corrompu. Le lien reste intact.",
  "receive.saveas.label": "Enregistrer sous",
  "receive.saveas.hint": "Nom local uniquement, jamais envoyé au relais.",
  "receive.button.claim": "Déverrouiller et télécharger",
  "receive.warning.claimed":
    "Dépôt réclamé. Ne rechargez pas cet onglet avant la fin du téléchargement.",
  "receive.warning.large_file":
    "Ce fichier est volumineux. Pour de meilleurs résultats, utilisez la CLI (nulldrop receive) ou Chrome/Edge. Ce navigateur met le fichier en mémoire tampon.",
  "receive.success.saved": "Fichier enregistré. Ce lien est désormais inactif.",
  "receive.success.saved_unconfirmed":
    "Fichier enregistré. Impossible de confirmer la suppression immédiate ; ce lien expire à {ts}.",
  "receive.success.bundle_ready":
    "Lot déchiffré ({count} fichiers). Ce lien est désormais inactif.",
  "receive.success.bundle_ready_unconfirmed":
    "Lot déchiffré ({count} fichiers). Impossible de confirmer la suppression immédiate ; ce lien expire à {ts}.",
  "receive.bundle.summary": "{count} fichiers, {size} au total",
  "receive.bundle.col_file": "Fichier",
  "receive.bundle.col_size": "Taille",
  "receive.bundle.download": "Télécharger",
  "receive.bundle.saved": "Enregistré",
  "receive.bundle.download_all": "Tout télécharger",
  "receive.success.copy_hash_aria": "Copier l'empreinte SHA-256",
  "receive.success.send_another": "Envoyer un fichier",
  "receive.view_as_text": "Voir en texte",
  "receive.text_preview.copy": "Copier le texte",

  "crypto.engine.webcrypto": "WebCrypto AES-256-GCM",
  "crypto.engine.wasm": "WASM AES-256-GCM",

  "progress.initializing": "Initialisation du chiffrement...",
  "progress.pow_request": "Demande du défi de preuve de travail...",
  "progress.pow_solving": "Résolution de la preuve de travail (difficulté {n})...",
  "progress.pow_retrying": "Preuve de travail expirée, nouvelle tentative...",
  "progress.creating_drop": "Création du dépôt...",
  "progress.deriving_pw": "Dérivation de la clé (Argon2id m=64 MiB, t=3, p=4)...",
  "progress.claiming": "Récupération du dépôt...",
  "progress.cancelled": "Envoi annulé.",
  "progress.rate_limited_retry": "Limite atteinte. Nouvelle tentative dans {s}s...",
  "progress.transient_retry": "Erreur temporaire du relais ({status}). Nouvel essai...",
  "progress.network_retry": "Erreur réseau. Nouvel essai...",

  "error.invalid_link": "Ce lien de dépôt est invalide.",
  "error.missing_key": "La clé de déchiffrement est absente de ce lien.",
  "error.malformed_key": "La clé de déchiffrement de ce lien est mal formée.",
  "error.unsupported_version": "Version de lien non prise en charge.",
  "error.fragment_detail": "Ouvrez le lien complet incluant le fragment #.",
  "error.reload_link_detail": "Rechargez le lien de partage original pour réessayer.",
  "error.expired": "Ce dépôt n'est plus disponible.",
  "error.expired_detail": "Il a déjà été réclamé, supprimé ou a expiré.",
  "error.not_ready": "L'envoi est toujours en cours.",
  "error.not_ready_detail":
    "Attendez quelques secondes que l'expéditeur termine et réessayez.",
  "error.rate_limited": "Trop de requêtes. Patientez et réessayez.",
  "error.rate_limited_secs":
    "Trop de requêtes. Patientez {seconds} secondes et réessayez.",
  "error.rate_limited_detail":
    "Patientez avant de réessayer, ou passez par Tor pour changer d'IP de sortie.",
  "error.too_large": "Le fichier dépasse la taille maximale du relais.",
  "error.too_large_detail":
    "Demandez à l'opérateur d'augmenter NULLDROP_MAX_DROP_BYTES ou utilisez une licence supérieure.",
  "error.storage_full":
    "Le stockage du relais est plein. Réessayez plus tard ou utilisez un autre relais.",
  "error.storage_full_detail": "Le quota disque du relais est plein.",
  "error.upload_interrupted": "Envoi interrompu. Démarrez un nouveau dépôt.",
  "error.upload_interrupted_detail": "L'état de l'envoi a été interrompu.",
  "error.pow_failed": "Échec de la preuve de travail. Réessayez.",
  "error.pow_failed_detail":
    "Des échecs répétés peuvent indiquer un décalage d'horloge système.",
  "error.license_required":
    "Ce relais exige une licence. Saisissez une licence ci-dessus ou utilisez un relais gratuit.",
  "error.license_required_detail":
    "Saisissez votre licence ci-dessus ou utilisez un relais gratuit.",
  "error.license_invalid": "Le code de licence est invalide ou mal formé.",
  "error.license_invalid_detail":
    "Vérifiez que la chaîne ndl1.... complète a été collée sans troncature.",
  "error.license_expired": "Le code de licence a expiré.",
  "error.license_expired_detail": "Demandez une nouvelle licence à l'opérateur.",
  "error.license_not_yet_valid": "Le code de licence n'est pas encore valide.",
  "error.license_not_yet_valid_detail": "Vérifiez l'horloge de votre système.",
  "error.license_used": "Ce code de licence a déjà été utilisé.",
  "error.license_used_detail":
    "Chaque licence est à usage unique. Demandez-en une nouvelle à l'opérateur.",
  "error.credit_used": "Ce crédit de quota a déjà été dépensé.",
  "error.credit_used_detail":
    "Arrêt immédiat sans saut automatique pour éviter toute corrélation entre dépôts. Ouvrez un nouveau circuit Tor et retirez le crédit utilisé avant de réessayer.",
  "error.credit_invalid": "Le crédit de quota est invalide ou mal formé.",
  "error.credit_invalid_detail":
    "Vérifiez que le jeton ndc1. ou le carnet .ndcredits n'est pas corrompu.",
  "error.credit_expired": "L'époque du crédit de quota a expiré.",
  "error.credit_expired_detail":
    "Les crédits sont valables 90 jours à compter du début de leur mois d'époque.",
  "error.credit_limit_exceeded": "Le dépôt dépasse la limite maximale de taille par crédits du relais.",
  "error.credit_limit_exceeded_detail":
    "Choisissez un fichier plus petit ou divisez-le en plusieurs dépôts.",
  "error.epoch_unknown": "La clé d'époque du crédit n'est pas épinglée sur ce relais.",
  "error.epoch_unknown_detail":
    "Incluez la ligne # epoch_cert:<kid>:<cert> de votre carnet .ndcredits.",
  "error.epoch_cert_invalid": "Le certificat d'époque est invalide ou non fiable.",
  "error.epoch_cert_invalid_detail":
    "Le relais a rejeté la signature ou l'empreinte du certificat d'époque.",
  "error.insufficient_credits": "Crédits de quota insuffisants.",
  "error.insufficient_credits_detail":
    "Chargez davantage de .ndcredits ou achetez un pack de crédits avant d'envoyer.",
  "error.network": "Erreur réseau. Vérifiez votre connexion et réessayez.",
  "error.network_detail": "Impossible de joindre le relais.",
  "error.relay": "Erreur du relais. Réessayez.",
  "error.relay_detail":
    "Vérifiez votre connexion et réessayez si le dépôt n'a pas expiré.",
  "error.retry": "Réessayez.",
  "error.decryption_failed": "Échec du déchiffrement.",
  "error.decryption_failed_detail":
    "Vérifiez le mot de passe et que le lien complet (#p1. ou fragment de clé) est intact.",
  "error.newer_version": "Une version plus récente de NullDrop est requise.",
  "error.newer_version_detail":
    "Ce dépôt a été créé par une version plus récente de NullDrop. Mettez à jour pour déchiffrer.",
  "error.text_empty": "Saisissez d'abord du texte à chiffrer.",
  "error.text_too_large":
    "Le texte est trop volumineux ({size}). Utilisez un fichier ou augmentez la limite du relais.",
  "error.bundle_invalid_filename": "Nom de fichier invalide dans le lot : {name}",
  "error.bundle_invalid_filename_detail":
    "Renommez le fichier avec un nom valide sans noms réservés ni caractères interdits.",
  "error.bundle_duplicate_filename": "Nom de fichier en double dans le lot : {name}",
  "error.bundle_duplicate_filename_detail":
    "Tous les fichiers d'un lot doivent avoir des noms uniques (insensible à la casse).",
  "error.bundle_metadata_too_large":
    "Les métadonnées du lot dépassent la limite de 4 KiB ; envoyez moins de fichiers ou des noms plus courts.",
  "error.bundle_metadata_too_large_detail":
    "Réduisez le nombre de fichiers ou raccourcissez leurs noms et réessayez.",
  "error.bundle_invalid_manifest": "Le manifeste du lot est invalide ou corrompu.",
  "error.bundle_invalid_manifest_detail":
    "Les métadonnées déchiffrées du lot ont échoué à la validation. Aucun fichier n'a été exposé.",

  "footer.a3_label": "Avis sur le modèle de menaces (A3) :",
  "footer.a3_text":
    " Un observateur passif global surveillant l'expéditeur et le destinataire peut corréler la temporalité du trafic. Tor augmente le coût de cette corrélation, mais ne la résout pas.",
  "footer.font_licenses": "Licences des polices (SIL OFL 1.1)",
  "footer.docs_link": "Documentation",
  "footer.status_transparency": "Statut et transparence",

  "send.success.share_link": "Partager",
  "send.success.revoke_btn": "Détruire / Révoquer maintenant",
  "send.success.revoke_confirm": "Cliquez à nouveau pour supprimer définitivement",
  "send.success.revoked_notice":
    "Dépôt supprimé définitivement du relais. Ce lien n'est plus valide.",

  "status.modal.title": "Statut du relais et transparence des époques",
  "status.modal.subtitle":
    "Métadonnées publiques sans PII du relais et empreintes des clés d'époque RSA-2048 mensuelles actives pour vérification indépendante anti-marquage.",
  "status.modal.loading": "Chargement du statut du relais...",
  "status.modal.version": "Version",
  "status.modal.uptime": "Disponibilité",
  "status.modal.credits": "Crédits aveugles",
  "status.modal.credits_on": "Activés",
  "status.modal.credits_off": "Désactivés",
  "status.modal.no_epochs": "Aucune clé d'époque mensuelle épinglée pour le moment.",
  "status.modal.epoch_label": "Époque",
  "status.modal.copy_fp": "Copier SHA-256",
  "status.modal.error": "Impossible de charger le statut du relais. Réessayez.",

  "admin.auth.title": "Authentification administrateur",
  "admin.auth.label": "Jeton administrateur",
  "admin.auth.unlock": "Déverrouiller",
  "admin.auth.lock": "Verrouiller / Effacer le jeton",

  "payment.header_btn": "Mettre à niveau",
  "payment.buy_license_btn": "Acheter une licence",
  "payment.upgrade_btn": "Acheter une licence",
  "payment.upgrade_banner_fit":
    "Les fichiers sélectionnés ({size}) dépassent la limite gratuite ({limit}). Débloquez {tier} ({price}) pour ce dépôt.",
  "payment.upgrade_banner_generic":
    "Les fichiers sélectionnés ({size}) dépassent la limite gratuite ({limit}). Achetez une licence à usage unique pour augmenter la limite.",
  "payment.modal.title": "Acheter une licence à usage unique",
  "payment.modal.subtitle":
    "Sans compte ni e-mail. Chaque licence débloque un dépôt chiffré plus volumineux ou conservé plus longtemps.",
  "payment.modal.close_aria": "Fermer",
  "payment.modal.tier_meta": "Jusqu'à {size}, conservation {days} j",
  "payment.modal.continue": "Continuer vers le paiement",
  "payment.modal.creating": "Création de la facture...",
  "payment.modal.waiting": "En attente de confirmation du paiement...",
  "payment.modal.open_checkout": "Ouvrir la page de paiement",
  "payment.modal.cancel": "Annuler",
  "payment.modal.ready_title":
    "Paiement confirmé. Votre licence à usage unique est prête.",
  "payment.modal.use_license": "Utiliser cette licence",
  "payment.modal.copy_license": "Copier la licence",
  "payment.modal.error_load": "Impossible de charger les offres. Réessayez.",
  "payment.modal.error_checkout": "Impossible de lancer le paiement. Réessayez.",
  "payment.modal.error_expired": "Cette commande de paiement a expiré.",
  "payment.modal.error_poll": "Impossible de vérifier le statut du paiement. Réessayez.",
  "payment.buy_credits_btn": "Acheter du quota",
  "payment.modal.title_credits": "Acheter du quota à signature aveugle",
  "payment.modal.subtitle_credits":
    "Sans compte ni e-mail. Le quota est décompté par tranches de 256 MiB (0,25 GiB) (<= 30 j ; 2× pour 31–90 j) et reste cryptographiquement non corrélable.",
  "payment.modal.tier_meta_credits": "{gib} · jusqu'à {size}",
  "payment.modal.mint_title": "Paiement confirmé. Émettez vos crédits de quota à signature aveugle.",
  "payment.modal.mint_redirect_note":
    "De retour du paiement. Vous pouvez revenir à votre onglet initial ou émettre vos crédits directement ici.",
  "payment.modal.mint_btn": "Paiement confirmé — Émettre et télécharger le carnet",
  "payment.modal.mint_btn_redirect": "Émettre les crédits ici",
  "payment.modal.minting": "Aveuglement, émission et vérification des crédits...",
  "payment.modal.mint_done_title":
    "{gib} chargés et prêts à l'emploi — rien à coller.",
  "payment.modal.mint_done_hint":
    "Un carnet de sauvegarde ({filename}) a été enregistré dans votre dossier Téléchargements. Glissez-le sur NullDrop à tout moment pour restaurer votre quota sur un autre navigateur ou appareil.",
  "payment.modal.mint_done_close": "Commencer l'envoi →",
  "payment.modal.mint_done_redownload": "Retélécharger la sauvegarde",
  "payment.modal.error_already_minted":
    "Cette commande a déjà été émise dans un autre onglet ou une autre session. Vérifiez votre fichier .ndcredits téléchargé ou revenez à l'onglet initial.",
  "payment.modal.error_mint":
    "Impossible d'émettre les crédits. Réessayer renverra exactement la même requête aveugle en toute sécurité.",
  "payment.modal.error_epoch_mismatch":
    "Incohérence de clé d'époque entre le vendeur et le relais (marquage potentiel). Émission annulée.",

  "send.credits.label": "Quota",
  "send.credits.buy_btn": "Acheter du quota",
  "send.credits.balance": "{gib} disponibles",
  "send.credits.balance_empty": "Aucun quota chargé",
  "send.credits.load_file": "Charger",
  "send.credits.open_inplace": "Lier un fichier",
  "send.credits.clear": "Effacer",
  "send.credits.remember": "Mémoriser le quota dans ce navigateur",
  "send.quota.advanced_summary": "Coller un code ou une licence classique",
  "send.credits.download_remaining": "Télécharger le carnet de {gib} (.ndcredits)",
  "send.credits.save_inplace": "Enregistrer le carnet sur place",
  "send.credits.saved_inplace": "Enregistré",
  "send.credits.paste_placeholder": "Collez un carnet ndc1. ou une licence ndl1....",
  "send.credits.parse_error": "Format de crédit ou de carnet invalide.",
  "send.credits.cost_estimate": "Coût estimé : {gib} ({mult}× conservation)",
  "send.credits.cost_insufficient":
    "Quota insuffisant : {gib} requis ({mult}×), {available} disponibles.",
  "send.credits.unpinned_conflict":
    "Impossible de combiner deux clés d'époque non épinglées à la création ; émettez ou chargez des crédits d'une même époque, ou épinglez d'abord une époque.",
  "send.credits.mutual_exclusion_license":
    "Les crédits et les codes de licence à usage unique sont mutuellement exclusifs.",
  "send.credits.receipt_remaining": "Quota restant : {gib}",
  "send.credits.credit_used_title": "Envoi arrêté : crédit déjà dépensé (403 CREDIT_USED)",
  "send.credits.credit_used_body":
    "Arrêt immédiat sans essayer un autre crédit. Un saut automatique pourrait corréler ce dépôt au précédent sur le relais. Ouvrez un nouveau circuit Tor avant de réessayer, ou retirez le crédit utilisé ci-dessous.",
  "send.credits.credit_used_skip_btn": "Retirer le crédit utilisé et continuer",
};
