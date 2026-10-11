from pathlib import Path


def dashboard_html() -> str:
    """Compatibility renderer; canonical frontend sources live in web/."""
    web = Path(__file__).resolve().parent.parent / "web"
    html = (web / "index.html").read_text()
    html = html.replace('<link rel="stylesheet" href="/assets/app.css" />',
                        '<style>' + (web / "assets/app.css").read_text() + '</style>')
    html = html.replace('<script src="/assets/app.js"></script>',
                        '<script>' + (web / "assets/app.js").read_text() + '</script>')
    return html
