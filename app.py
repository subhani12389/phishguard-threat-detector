"""
PhishGuard — Smart Phishing Website Detection & Cyber Threat Alert System.
Flask web server and REST API.
"""

from __future__ import annotations

import os
from flask import Flask, Response, jsonify, render_template, request

from analyzer import analyze_url
from database import (
    clear_scans,
    delete_scan,
    export_scans_csv,
    get_scan,
    get_stats,
    init_db,
    list_scans,
    save_scan,
)

MAX_BULK_URLS = 25


def create_app(seed_samples: bool = True) -> Flask:
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024  # 256 KB max request payload

    init_db(seed_samples=seed_samples)

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'"
        )
        return response

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok", "engine": "PhishGuard Heuristic Engine v2.0"})

    @app.route("/api/scan", methods=["POST"])
    def scan_url():
        payload = request.get_json(silent=True) or {}
        url = payload.get("url", "")
        try:
            report = analyze_url(url)
            saved = save_scan(report)
            return jsonify(saved), 201
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/scan/bulk", methods=["POST"])
    def scan_bulk():
        payload = request.get_json(silent=True) or {}
        raw_urls = payload.get("urls", [])
        if isinstance(raw_urls, str):
            raw_urls = [line.strip() for line in raw_urls.splitlines() if line.strip()]
        if not isinstance(raw_urls, list):
            return jsonify({"error": "Provide 'urls' as a list or newline-separated string."}), 400

        cleaned = [u.strip() for u in raw_urls if isinstance(u, str) and u.strip()]
        if not cleaned:
            return jsonify({"error": "Please enter at least one URL to analyze."}), 400
        if len(cleaned) > MAX_BULK_URLS:
            return jsonify({"error": f"Bulk scan supports up to {MAX_BULK_URLS} URLs per batch."}), 400

        results = []
        errors = []
        for u in cleaned:
            try:
                report = analyze_url(u)
                results.append(save_scan(report))
            except ValueError as exc:
                errors.append({"url": u, "error": str(exc)})

        return jsonify({
            "scanned": len(results),
            "failed": len(errors),
            "results": results,
            "errors": errors,
        }), 201

    @app.route("/api/history", methods=["GET"])
    def history_list():
        search = request.args.get("q", "")
        risk_level = request.args.get("level", "")
        try:
            limit = int(request.args.get("limit", 20))
            offset = int(request.args.get("offset", 0))
        except ValueError:
            return jsonify({"error": "Invalid pagination parameters."}), 400

        data = list_scans(search=search, risk_level=risk_level, limit=limit, offset=offset)
        return jsonify(data)

    @app.route("/api/history/<int:scan_id>", methods=["GET"])
    def history_detail(scan_id: int):
        scan = get_scan(scan_id)
        if scan is None:
            return jsonify({"error": "Scan record not found."}), 404
        return jsonify(scan)

    @app.route("/api/history/<int:scan_id>", methods=["DELETE"])
    def history_delete(scan_id: int):
        if not delete_scan(scan_id):
            return jsonify({"error": "Scan record not found."}), 404
        return jsonify({"deleted": True, "id": scan_id})

    @app.route("/api/history", methods=["DELETE"])
    def history_clear():
        removed = clear_scans()
        return jsonify({"cleared": True, "removed_count": removed})

    @app.route("/api/stats", methods=["GET"])
    def stats():
        return jsonify(get_stats())

    @app.route("/api/export/csv", methods=["GET"])
    def export_csv():
        search = request.args.get("q", "")
        risk_level = request.args.get("level", "")
        csv_data = export_scans_csv(search=search, risk_level=risk_level)
        return Response(
            csv_data,
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="phishguard-scan-history.csv"'},
        )

    @app.errorhandler(404)
    def handle_404(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Endpoint not found."}), 404
        return render_template("index.html"), 404

    @app.errorhandler(413)
    def handle_413(_err):
        return jsonify({"error": "Request payload too large."}), 413

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    print(f"PhishGuard running at http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=debug_mode)
