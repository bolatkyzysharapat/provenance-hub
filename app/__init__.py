from pathlib import Path
from flask import Flask, flash, redirect, render_template, request, send_from_directory, session, url_for
from app.database import get_certificate, init_db, list_certificates, list_recent_events
from app.services.provenance_service import ProvenanceService

TRANSLATIONS = {
    "en": {
        "brand": "ProvenanceHub",
        "nav_registry": "Registry",
        "nav_protect": "Protect File",
        "nav_verify": "Verify File",
        "hero_pill": "Azure Provenance Seal · Design Patterns",
        "hero_title": "Content Provenance & Integrity Verification",
        "hero_italic": "verified.",
        "hero_desc": "Register digital works, embed provenance metadata tags, detect duplicates or AI-style heuristics, and verify file integrity.",
        "btn_protect": "Protect Work",
        "btn_verify": "Verify File",
        "seal_1_tag": "SEAL 01",
        "card_1_title": "SHA-256 & Lineage",
        "card_1_desc": "Cryptographic digest, derived-from version links, and ownership conflict detection.",
        "seal_2_tag": "SEAL 02",
        "card_2_title": "Provenance Tag & AI Signal",
        "card_2_desc": "Embeds certificate metadata into PNG/text files and estimates heuristic AI signals.",
        "seal_3_tag": "SEAL 03",
        "card_3_title": "Duplicate & Diff Forensics",
        "card_3_desc": "Finds exact/near duplicates, summarizes modifications, and logs audit events.",
        "registry_title": "Registered Certificates",
        "search_placeholder": "Search by title, author, ID, or license...",
        "registry_empty": "No matching certificates found.",
        "author_label": "Author",
        "license_label": "License",
        "derived_label": "Derived from",
        "conflict_badge": "Ownership Conflict",
        "open_btn": "Open",
        "copy_btn": "Copy",
        "copied_btn": "Copied",
        "events_title": "Event Audit Log (Observer)",
        "events_empty": "No events recorded yet.",
        "protect_title": "Register & Protect File",
        "field_title": "Work Title",
        "field_author": "Author / Rightsholder",
        "field_license": "License Type",
        "field_strategy": "Protection Strategy (Strategy)",
        "strategy_tag": "Embed Provenance Tag + SHA-256",
        "strategy_hash": "Quick SHA-256 Digest Only (No File Modification)",
        "field_derived": "Derived From Certificate ID (Optional, e.g. CP-1234ABCD)",
        "field_file": "File (PNG, JPG, TXT, MD, PY, etc.)",
        "submit_protect": "Issue Certificate",
        "verify_title": "Verify File Authenticity",
        "verify_desc": "Upload a file to verify hash integrity, detect duplicates or modifications, and inspect AI heuristic signals.",
        "submit_verify": "Verify",
        "ai_label": "AI Heuristic Signal",
        "near_dup_label": "Similar / Near-Duplicate Matches",
        "diff_label": "Modification Summary",
        "cert_heading": "Certificate",
        "cert_title": "Title",
        "cert_created": "Registered At",
        "cert_orig_hash": "Original SHA-256",
        "cert_prot_hash": "Protected SHA-256",
        "download_btn": "Download Protected File",
        "cmd_title": "License Management (Command + Undo)",
        "btn_update_license": "Update License",
        "btn_undo": "Undo Last Action (Command.undo)",
        "btn_delete": "Delete Certificate",
        "confirm_delete": "Delete this certificate and its stored files?",
        "history_title": "Certificate History",
        "license_all_rights": "All Rights Reserved",
        "license_cc_by": "Creative Commons BY 4.0",
        "license_commercial": "Commercial Use",
        "status_VERIFIED": "Authenticity verified",
        "msg_VERIFIED": "The file hash matches a registered record.",
        "status_MODIFIED_WITH_TAG": "File modified, but provenance tag preserved",
        "msg_MODIFIED_WITH_TAG": "SHA-256 changed (the file was edited), but the embedded provenance tag was detected.",
        "status_NEAR_DUPLICATE": "Similar / near-duplicate content detected",
        "msg_NEAR_DUPLICATE": "No exact hash match, but high text overlap with an existing certificate was found.",
        "status_UNKNOWN": "No matching record found",
        "msg_UNKNOWN": "The file does not match any registered record and contains no recognized provenance tag.",
        "flash_select_protect": "Please select a file to protect.",
        "flash_issued": "Certificate {cert_id} issued successfully.",
        "flash_conflict": "Warning: matching file hash already exists under another author.",
        "flash_select_verify": "Please upload a file to verify.",
        "flash_not_found": "Certificate not found.",
        "flash_license_updated": "License updated.",
        "flash_undo": "Last action reverted.",
        "flash_deleted": "Certificate {cert_id} and its stored files were deleted.",
    },
    "ru": {
        "brand": "ProvenanceHub",
        "nav_registry": "Реестр",
        "nav_protect": "Защитить файл",
        "nav_verify": "Проверить файл",
        "hero_pill": "Лазурная печать подлинности · Паттерны проектирования",
        "hero_title": "Подтверждение авторства и проверка целостности",
        "hero_italic": "в один клик.",
        "hero_desc": "Регистрируйте работы, встраивайте метку происхождения, выявляйте дубликаты, эвристические признаки ИИ и конфликты авторства.",
        "btn_protect": "Защитить работу",
        "btn_verify": "Проверить файл",
        "seal_1_tag": "ПЕЧАТЬ 01",
        "card_1_title": "SHA-256 и цепочка версий",
        "card_1_desc": "Криптографический отпечаток, связь с исходным сертификатом и контроль конфликтов авторства.",
        "seal_2_tag": "ПЕЧАТЬ 02",
        "card_2_title": "Метка и эвристика ИИ",
        "card_2_desc": "Встраиваем метку в PNG/текст и оцениваем вероятностные признаки ИИ-стиля.",
        "seal_3_tag": "ПЕЧАТЬ 03",
        "card_3_title": "Дубликаты и анализ правок",
        "card_3_desc": "Находим похожие тексты, показываем объём изменений и фиксируем события аудита.",
        "registry_title": "Зарегистрированные сертификаты",
        "search_placeholder": "Поиск по названию, автору, ID или лицензии...",
        "registry_empty": "Подходящих сертификатов не найдено.",
        "author_label": "Автор",
        "license_label": "Лицензия",
        "derived_label": "На основе",
        "conflict_badge": "Конфликт авторства",
        "open_btn": "Открыть",
        "copy_btn": "Копировать",
        "copied_btn": "Скопировано",
        "events_title": "Журнал событий (Observer)",
        "events_empty": "Событий пока нет.",
        "protect_title": "Регистрация и защита файла",
        "field_title": "Название работы",
        "field_author": "Автор / Правообладатель",
        "field_license": "Тип лицензии",
        "field_strategy": "Стратегия защиты (Strategy)",
        "strategy_tag": "Встраивание метки происхождения + SHA-256",
        "strategy_hash": "Быстрая фиксация SHA-256 без изменения файла",
        "field_derived": "ID исходного сертификата (необязательно, напр. CP-1234ABCD)",
        "field_file": "Файл (PNG, JPG, TXT, MD, PY и др.)",
        "submit_protect": "Создать сертификат",
        "verify_title": "Проверка подлинности файла",
        "verify_desc": "Загрузите файл для проверки хэша, поиска дубликатов/правок и эвристического анализа ИИ.",
        "submit_verify": "Проверить",
        "ai_label": "Эвристический сигнал ИИ",
        "near_dup_label": "Похожие работы / совпадения текста",
        "diff_label": "Сводка изменений",
        "cert_heading": "Сертификат",
        "cert_title": "Название",
        "cert_created": "Дата регистрации",
        "cert_orig_hash": "SHA-256 оригинала",
        "cert_prot_hash": "SHA-256 защищённого файла",
        "download_btn": "Скачать защищённый файл",
        "cmd_title": "Управление лицензией (Command + Undo)",
        "btn_update_license": "Обновить лицензию",
        "btn_undo": "Отменить последнее действие (Command.undo)",
        "btn_delete": "Удалить сертификат",
        "confirm_delete": "Удалить этот сертификат и сохранённые файлы?",
        "history_title": "История сертификата",
        "license_all_rights": "Все права защищены",
        "license_cc_by": "Creative Commons BY 4.0",
        "license_commercial": "Коммерческое использование",
        "status_VERIFIED": "Подлинность подтверждена",
        "msg_VERIFIED": "Хэш файла совпадает с зарегистрированной записью.",
        "status_MODIFIED_WITH_TAG": "Файл изменён, но метка автора сохранена",
        "msg_MODIFIED_WITH_TAG": "SHA-256 изменился (файл редактировали), однако обнаружена встроенная метка подлинности.",
        "status_NEAR_DUPLICATE": "Обнаружен похожий текст / возможный дубликат",
        "msg_NEAR_DUPLICATE": "Точного совпадения хэша нет, но найдено высокое текстовое сходство с записью в реестре.",
        "status_UNKNOWN": "Совпадений в реестре не найдено",
        "msg_UNKNOWN": "Файл не совпадает с записями реестра и не содержит распознанной метки.",
        "flash_select_protect": "Выберите файл для защиты.",
        "flash_issued": "Сертификат {cert_id} успешно создан.",
        "flash_conflict": "Внимание: такой хэш файла уже зарегистрирован под другим автором.",
        "flash_select_verify": "Загрузите файл для проверки подлинности.",
        "flash_not_found": "Сертификат не найден.",
        "flash_license_updated": "Лицензия обновлена.",
        "flash_undo": "Последнее действие отменено.",
        "flash_deleted": "Сертификат {cert_id} и его файлы удалены.",
    },
}


def _get_lang() -> str:
    lang = session.get("lang", "en")
    return lang if lang in TRANSLATIONS else "en"


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = "dev-provenance-key-change-in-prod"

    base_dir = Path(__file__).resolve().parent.parent
    db_path = base_dir / "provenance.db"
    originals_dir = base_dir / "storage" / "originals"
    protected_dir = base_dir / "storage" / "protected"
    originals_dir.mkdir(parents=True, exist_ok=True)
    protected_dir.mkdir(parents=True, exist_ok=True)

    init_db(db_path)
    service = ProvenanceService(db_path, originals_dir, protected_dir)

    @app.context_processor
    def inject_i18n():
        lang = _get_lang()
        return {"current_lang": lang, "t": TRANSLATIONS[lang]}

    @app.route("/set-lang/<lang>")
    def set_lang(lang: str):
        session["lang"] = lang if lang in TRANSLATIONS else "en"
        return redirect(request.referrer or url_for("index"))

    @app.route("/")
    def index():
        query = request.args.get("q", "").strip().lower()
        certs = list_certificates(db_path)
        if query:
            certs = [
                c for c in certs
                if query in c.title.lower()
                or query in c.author_name.lower()
                or query in c.cert_id.lower()
                or query in c.license_type.lower()
            ]
        events = list_recent_events(db_path)
        return render_template("index.html", certificates=certs, events=events, search_query=request.args.get("q", ""))

    @app.route("/protect", methods=["GET", "POST"])
    def protect():
        t = TRANSLATIONS[_get_lang()]
        if request.method == "POST":
            uploaded = request.files.get("file")
            if not uploaded or not uploaded.filename:
                flash(t["flash_select_protect"], "error")
                return redirect(url_for("protect"))

            cert = service.protect_file(
                raw_filename=uploaded.filename,
                file_bytes=uploaded.read(),
                title=request.form.get("title", ""),
                author_name=request.form.get("author_name", ""),
                license_type=request.form.get("license_type", "All Rights Reserved"),
                strategy_key=request.form.get("strategy", "provenance_tag"),
                derived_from=request.form.get("derived_from", ""),
            )
            flash(t["flash_issued"].format(cert_id=cert.cert_id), "success")
            if cert.conflict_flag:
                flash(t["flash_conflict"], "error")
            return redirect(url_for("certificate_detail", cert_id=cert.cert_id))

        return render_template("protect.html")

    @app.route("/verify", methods=["GET", "POST"])
    def verify():
        t = TRANSLATIONS[_get_lang()]
        result = None
        if request.method == "POST":
            uploaded = request.files.get("file")
            if not uploaded or not uploaded.filename:
                flash(t["flash_select_verify"], "error")
                return redirect(url_for("verify"))
            result = service.verify_file(uploaded.filename, uploaded.read())
        return render_template("verify.html", result=result)

    @app.route("/certificate/<cert_id>")
    def certificate_detail(cert_id: str):
        t = TRANSLATIONS[_get_lang()]
        cert = get_certificate(db_path, cert_id)
        if not cert:
            flash(t["flash_not_found"], "error")
            return redirect(url_for("index"))
        return render_template("certificate.html", cert=cert)

    @app.route("/certificate/<cert_id>/license", methods=["POST"])
    def update_license(cert_id: str):
        t = TRANSLATIONS[_get_lang()]
        new_license = request.form.get("license_type", "Creative Commons BY 4.0")
        service.update_license(cert_id, new_license)
        flash(t["flash_license_updated"], "success")
        return redirect(url_for("certificate_detail", cert_id=cert_id))

    @app.route("/certificate/<cert_id>/undo", methods=["POST"])
    def undo_action(cert_id: str):
        t = TRANSLATIONS[_get_lang()]
        service.undo_last_action(cert_id)
        flash(t["flash_undo"], "success")
        return redirect(url_for("certificate_detail", cert_id=cert_id))

    @app.route("/certificate/<cert_id>/delete", methods=["POST"])
    def delete_certificate(cert_id: str):
        t = TRANSLATIONS[_get_lang()]
        removed = service.delete_certificate(cert_id)
        if not removed:
            flash(t["flash_not_found"], "error")
            return redirect(url_for("index"))
        flash(t["flash_deleted"].format(cert_id=cert_id), "success")
        return redirect(url_for("index"))

    @app.route("/download/<filename>")
    def download_protected(filename: str):
        return send_from_directory(protected_dir, filename, as_attachment=True)

    return app