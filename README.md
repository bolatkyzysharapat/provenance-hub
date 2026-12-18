# ProvenanceHub

**ProvenanceHub** is a Flask-based web platform for digital content provenance, authorship registration, and integrity verification. It demonstrates a 4-layer architecture implementing **7 Gang of Four (GoF) design patterns** alongside **SOLID principles**, backed by SQLite persistence and Pillow-based media processing.

---

## Problem Statement

Modern digital workflows face three core risks when sharing and verifying files:
- **Unauthorized tampering:** Even minor edits break trust in the authenticity of an asset.
- **Weak authorship tracking:** Files detached from metadata lose clear ownership and licensing history.
- **Tightly coupled verification logic:** Hard-coding hashing, watermarking, and similarity checks inside web routes makes systems fragile and hard to extend.

## Solution & Architecture

ProvenanceHub separates responsibilities into **4 layers**:
1. **Presentation Layer** (`app/templates/`, `app/static/css/`): Clean Jinja2 templates for asset protection, verification, and provenance certificates.
2. **Application / Route Layer** (`app/__init__.py`, `run.py`): Flask application factory handling HTTP requests and delegating business logic.
3. **Service & Pattern Layer** (`app/services/provenance_service.py`, `app/patterns/`): Encapsulates core provenance workflows, cryptographic SHA-256 verification, similarity checks, and GoF design patterns.
4. **Data & Storage Layer** (`app/database.py`, `storage/`): SQLite database persistence and local file storage for originals and protected outputs.

### Implemented GoF Design Patterns (7)

| Category | Pattern | Class / Component | Responsibility |
| :--- | :--- | :--- | :--- |
| **Creational** | Factory Method | `AssetHandlerFactory` | Creates the appropriate handler for supported asset types. |
| **Creational** | Builder | `ProvenanceCertificateBuilder` | Step-by-step construction of structured provenance certificates. |
| **Structural** | Decorator | `HashStampDecorator`, `MetadataWatermarkDecorator` | Dynamically attaches hash stamps and metadata watermarks to assets. |
| **Structural** | Facade | `VerificationFacade` | Provides a unified, simplified interface for running verification checks. |
| **Behavioral** | Strategy | `STRATEGIES` | Swappable algorithms for integrity and similarity verification. |
| **Behavioral** | Observer | `AuditLogObserver` | Records provenance events and status changes into an audit log. |
| **Behavioral** | Command | `ChangeLicenseCommand` | Encapsulates license modification actions for clean execution and tracking. |

---

## Tech Stack

- **Backend:** Python 3, Flask
- **Database:** SQLite
- **Media Processing:** Pillow
- **Frontend:** HTML5, CSS3, Jinja2
- **Security & Standards:** SHA-256 hashing (NIST FIPS 180-4), Jaccard similarity, C2PA / ISO/IEC 27001 concepts

---

## Project Structure

```text
content_provenance_hub/
├── app/
│   ├── __init__.py
│   ├── database.py
│   ├── patterns/
│   │   ├── __init__.py
│   │   ├── creational.py      # Factory Method & Builder
│   │   ├── structural.py      # Decorator & Facade
│   │   └── behavioral.py      # Strategy, Observer & Command
│   ├── services/
│   │   ├── __init__.py
│   │   └── provenance_service.py
│   ├── static/
│   │   └── css/
│   │       └── style.css
│   └── templates/
│       ├── base.html
│       ├── index.html
│       ├── protect.html
│       ├── verify.html
│       └── certificate.html
├── docs/
│   └── ProvenanceHub_Report_Bolatkyzy_Sharapat_SIS-2413CS.docx
├── requirements.txt
├── run.py
├── .gitignore
└── README.md