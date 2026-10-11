from pathlib import Path


def login_html() -> str:
    """Compatibility renderer for the canonical static login page."""
    web = Path(__file__).resolve().parent.parent / "web"
    return (web / "login.html").read_text().replace(
        '<link rel="stylesheet" href="/assets/login.css">',
        '<style>' + (web / "assets/login.css").read_text() + '</style>'
    ).replace('<script src="/assets/login.js"></script>',
              '<script>' + (web / "assets/login.js").read_text() + '</script>')
