"""Report string translations (English/French).

The scan data itself (Severity enum values, JSON export, etc.) always
stays in canonical English regardless of report language — only what's
rendered in the PDF/HTML template is translated, via the `t` dict passed
into the Jinja context (see reporting/generator.py).
"""

from __future__ import annotations

SUPPORTED_LANGUAGES = ("en", "fr")
DEFAULT_LANGUAGE = "en"

_STRINGS: dict[str, dict] = {
    "en": {
        "report_title": "Pentest Report",
        "security_audit": "Security Audit",
        "target": "Target",
        "ip_address": "IP Address",
        "test_date": "Test Date",
        "max_severity": "Max Severity",
        "generated_by": "Generated {date} by CyberLens",
        "confidential": "CONFIDENTIAL",
        "tagline": "Application Security & Attack Surface Scanner",
        "section_1_title": "1. Executive Summary",
        "section_2_title": "2. Methodology",
        "section_3_title": "3. Technical Information",
        "section_4_title": "4. Discovered Endpoints",
        "section_5_title": "5. Findings",
        "section_6_title": "6. Attack Paths",
        "section_7_title": "7. Passed Controls",
        "section_8_title": "8. Prioritized Recommendations",
        "section_9_title": "9. Conclusion",
        "exec_summary_static": (
            "A security audit of <strong>{target}</strong> was performed on {date} using "
            "CyberLens. The scan identified {critical} critical, {high} high, {medium} medium "
            "and {low} low severity findings, plus {info} informational notes, across "
            "{passed} passed control checks."
        ),
        "exec_summary_highest": (
            "The highest severity identified is <strong>{severity}</strong>. Findings are "
            "detailed in Section 5, ordered by severity, with remediation guidance for each."
        ),
        "exec_summary_no_findings": "No findings were identified by the modules run in this scan.",
        "endpoints_table_title": "Endpoints",
        "endpoints_intro": "Every path/URL confirmed reachable during this scan.",
        "no_endpoints_discovered": "No endpoints were confirmed reachable beyond the target itself.",
        "endpoint_url": "URL",
        "endpoint_method": "Method",
        "forms_table_title": "Discovered Forms",
        "forms_intro": "Forms found on the pages above (submitted only for GET forms, or POST "
        "forms when --active-forms was enabled).",
        "no_forms_discovered": "No forms were discovered on the crawled pages.",
        "form_page": "Page",
        "form_action": "Action",
        "form_method": "Method",
        "form_fields": "Fields",
        "form_inferred": "inferred — no <form> tag, real endpoint unknown",
        "methodology_phase": "Phase",
        "methodology_checks": "Checks performed",
        "methodology_rows": [
            ("Passive recon", "DNS enumeration, IP resolution, server banner fingerprint"),
            (
                "HTTP header analysis",
                "Security headers (CSP, HSTS, Permissions-Policy, COOP/COEP/CORP), cookie flags, CORS",
            ),
            ("TLS analysis", "Protocol version, cipher suite, certificate validity/expiry"),
            ("Endpoint discovery", "Common sensitive paths, OpenAPI/Swagger specification parsing"),
            (
                "Authentication testing",
                "JWT alg:none / weak-secret checks, auth endpoint rate-limit probing",
            ),
            ("Information disclosure", "Secret pattern matching, stack traces, internal route leakage"),
            ("WebSocket configuration", "Socket.IO handshake auth, CORS, version disclosure"),
        ],
        "no_findings_to_report": "No findings to report.",
        "description": "Description",
        "evidence": "Evidence",
        "evidence_screenshot": "Evidence (Screenshot)",
        "exploitation_proof": "Active Exploitation Proof (--offensive)",
        "impact": "Impact",
        "remediation": "Remediation",
        "poc_script": "Proof-of-Concept (standalone reproduction script)",
        "cvss": "CVSS",
        "cwe": "CWE",
        "endpoint": "Endpoint",
        "verification": "Verification",
        "verification_reproduced": "Reproduced on independent re-probe",
        "verification_not_reproduced": "Not reproduced on re-probe — review before acting",
        "verification_error": "Re-probe failed",
        "mitre_attack": "MITRE ATT&CK",
        "no_passed_controls": "No passed controls were recorded.",
        "attack_paths_intro": "Combinations of findings above that, together, lead to a worse "
        "outcome than any single one implies alone.",
        "no_attack_paths": "No cross-finding attack paths were identified.",
        "attack_path_findings": "Contributing findings",
        "no_remediation_needed": "No remediation actions required.",
        "priority": "Priority",
        "action": "Action",
        "related_finding": "Related finding",
        "urgent": "URGENT",
        "see_finding_description": "See finding description.",
        "conclusion_text": (
            "This report was generated automatically by CyberLens. Findings reflect only the "
            "modules executed during this scan; a manual review is recommended to validate "
            "business-logic and authorization flows that automated scanning cannot fully cover."
        ),
        "thank_you": "Thank you for using CyberLens.",
        "report_generated_on": "Report generated on: {date}",
        "severity_labels": {
            "CRITICAL": "CRITICAL",
            "HIGH": "HIGH",
            "MEDIUM": "MEDIUM",
            "LOW": "LOW",
            "INFO": "INFO",
        },
    },
    "fr": {
        "report_title": "Rapport de Pentest",
        "security_audit": "Audit de Sécurité",
        "target": "Cible",
        "ip_address": "Adresse IP",
        "test_date": "Date du Test",
        "max_severity": "Sévérité Maximale",
        "generated_by": "Généré le {date} par CyberLens",
        "confidential": "CONFIDENTIEL",
        "tagline": "Scanner de Sécurité Applicative et de Surface d'Attaque",
        "section_1_title": "1. Résumé Exécutif",
        "section_2_title": "2. Méthodologie",
        "section_3_title": "3. Informations Techniques",
        "section_4_title": "4. Endpoints Découverts",
        "section_5_title": "5. Constatations",
        "section_6_title": "6. Chaînes d'Attaque",
        "section_7_title": "7. Points Positifs",
        "section_8_title": "8. Recommandations Prioritaires",
        "section_9_title": "9. Conclusion",
        "exec_summary_static": (
            "Un audit de sécurité de <strong>{target}</strong> a été réalisé le {date} avec "
            "CyberLens. Le scan a identifié {critical} vulnérabilité(s) critique(s), {high} "
            "élevée(s), {medium} moyenne(s) et {low} faible(s), ainsi que {info} note(s) "
            "informative(s), sur {passed} contrôle(s) validé(s)."
        ),
        "exec_summary_highest": (
            "La sévérité la plus élevée identifiée est <strong>{severity}</strong>. Les "
            "détails sont présentés en section 5, classés par sévérité, avec les "
            "recommandations de remédiation associées."
        ),
        "exec_summary_no_findings": "Aucune vulnérabilité n'a été identifiée par les modules exécutés lors de ce scan.",
        "endpoints_table_title": "Endpoints",
        "endpoints_intro": "Chaque chemin/URL confirmé accessible durant ce scan.",
        "no_endpoints_discovered": "Aucun endpoint confirmé accessible en dehors de la cible elle-même.",
        "endpoint_url": "URL",
        "endpoint_method": "Méthode",
        "forms_table_title": "Formulaires Découverts",
        "forms_intro": "Formulaires trouvés sur les pages ci-dessus (soumis uniquement pour les "
        "formulaires GET, ou POST si --active-forms était activé).",
        "no_forms_discovered": "Aucun formulaire n'a été découvert sur les pages parcourues.",
        "form_page": "Page",
        "form_action": "Action",
        "form_method": "Méthode",
        "form_fields": "Champs",
        "form_inferred": "inféré — pas de balise <form>, endpoint réel inconnu",
        "methodology_phase": "Phase",
        "methodology_checks": "Vérifications effectuées",
        "methodology_rows": [
            ("Reconnaissance passive", "Énumération DNS, résolution IP, empreinte du bandeau serveur"),
            (
                "Analyse des en-têtes HTTP",
                "En-têtes de sécurité (CSP, HSTS, Permissions-Policy, COOP/COEP/CORP), indicateurs de cookies, CORS",
            ),
            ("Analyse TLS", "Version du protocole, suite de chiffrement, validité/expiration du certificat"),
            (
                "Découverte d'endpoints",
                "Chemins sensibles courants, analyse de la spécification OpenAPI/Swagger",
            ),
            (
                "Tests d'authentification",
                "JWT alg:none / secrets faibles, limitation de débit sur l'authentification",
            ),
            ("Divulgation d'informations", "Recherche de secrets, traces de pile, fuite de routes internes"),
            ("Configuration WebSocket", "Authentification du handshake Socket.IO, CORS, divulgation de version"),
        ],
        "no_findings_to_report": "Aucune vulnérabilité à signaler.",
        "description": "Description",
        "evidence": "Preuve",
        "evidence_screenshot": "Preuve (Capture d'écran)",
        "exploitation_proof": "Preuve d'exploitation active (--offensive)",
        "impact": "Impact",
        "remediation": "Remédiation",
        "poc_script": "Preuve de concept (script de reproduction autonome)",
        "cvss": "CVSS",
        "cwe": "CWE",
        "endpoint": "Endpoint",
        "verification": "Vérification",
        "verification_reproduced": "Reproduit lors d'une nouvelle vérification indépendante",
        "verification_not_reproduced": "Non reproduit lors de la nouvelle vérification — à examiner avant d'agir",
        "verification_error": "La nouvelle vérification a échoué",
        "mitre_attack": "MITRE ATT&CK",
        "no_passed_controls": "Aucun contrôle validé n'a été enregistré.",
        "attack_paths_intro": "Combinaisons des constatations ci-dessus qui, ensemble, "
        "mènent à un résultat pire que ce que chacune implique isolément.",
        "no_attack_paths": "Aucune chaîne d'attaque entre constatations n'a été identifiée.",
        "attack_path_findings": "Constatations impliquées",
        "no_remediation_needed": "Aucune action de remédiation requise.",
        "priority": "Priorité",
        "action": "Action",
        "related_finding": "Vulnérabilité associée",
        "urgent": "URGENT",
        "see_finding_description": "Voir la description de la vulnérabilité.",
        "conclusion_text": (
            "Ce rapport a été généré automatiquement par CyberLens. Les constatations "
            "reflètent uniquement les modules exécutés lors de ce scan ; une revue manuelle "
            "est recommandée pour valider la logique métier et les flux d'autorisation qu'un "
            "scan automatisé ne peut pas entièrement couvrir."
        ),
        "thank_you": "Merci d'avoir utilisé CyberLens.",
        "report_generated_on": "Rapport généré le : {date}",
        "severity_labels": {
            "CRITICAL": "CRITIQUE",
            "HIGH": "ÉLEVÉ",
            "MEDIUM": "MOYEN",
            "LOW": "FAIBLE",
            "INFO": "INFO",
        },
    },
}


def get_strings(language: str) -> dict:
    """Return the string table for `language`, falling back to English for
    any language not in SUPPORTED_LANGUAGES."""
    return _STRINGS.get(language, _STRINGS[DEFAULT_LANGUAGE])
