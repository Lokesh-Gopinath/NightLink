from __future__ import annotations

import argparse
import html
import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlsplit

import markdown

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
DOCS_DIR = REPO_ROOT / "docs"
TEMPLATE_PATH = SITE_DIR / "index.html"
OUTPUT_DIR = SITE_DIR / "build"
LINK_ATTRIBUTE = re.compile(
    r'(?P<attribute>\bhref|\bsrc)=(?P<quote>["\'])(?P<url>.*?)(?P=quote)'
)
HEADING = re.compile(r"^#\s+(.+?)\s*#*\s*$", re.MULTILINE)
LOGO_PATTERN = re.compile(r'pub const LOGO: &str = r#"(.*?)"#;', re.DOTALL)

DOC_GROUPS = {
    "identity-and-contacts.md": "Getting Started",
    "display-name.md": "Getting Started",
    "messaging.md": "Messaging & Groups",
    "group-chat.md": "Messaging & Groups",
    "file-transfer.md": "Messaging & Groups",
    "downloads.md": "Messaging & Groups",
    "tor-networking.md": "Privacy & Security",
    "security.md": "Privacy & Security",
    "themes.md": "Customization",
    "debugging.md": "Reference",
    "troubleshooting.md": "Reference",
    "development.md": "Reference",
}

DOC_ORDER = [
    "installation.md",
    "identity-and-contacts.md",
    "display-name.md",
    "messaging.md",
    "group-chat.md",
    "file-transfer.md",
    "downloads.md",
    "tor-networking.md",
    "security.md",
    "themes.md",
    "debugging.md",
    "troubleshooting.md",
    "development.md",
]


@dataclass
class Document:
    source: Path
    relative_source: Path
    section_id: str
    title: str
    group: str | None
    headings: list[dict[str, str]] = field(default_factory=list)


def slugify(text: str, separator: str = "-") -> str:
    text = re.sub(r"[^\w\s-]", "", text.lower())
    return re.sub(r"[\s_-]+", separator, text).strip(separator)


def document_title(source: Path, text: str) -> str:
    heading = HEADING.search(text)
    if heading:
        return heading.group(1).strip()
    return source.stem.replace("-", " ").replace("_", " ").title()


def read_ascii_logo() -> str:
    theme_source = (REPO_ROOT / "src" / "theme.rs").read_text(
        encoding="utf-8-sig"
    )
    match = LOGO_PATTERN.search(theme_source)
    if match is None:
        raise RuntimeError(f"Could not find LOGO in {REPO_ROOT / 'src' / 'theme.rs'}")
    return match.group(1).strip("\n")


def read_package_version() -> str:
    with (REPO_ROOT / "Cargo.toml").open("rb") as cargo_file:
        cargo = tomllib.load(cargo_file)

    package = cargo.get("package")
    if not isinstance(package, dict):
        raise RuntimeError("Cargo.toml must define a [package] table")
    version = package.get("version")
    if not isinstance(version, str) or not version:
        raise RuntimeError("Cargo.toml [package] must define a string version")
    return version


def collect_documents() -> list[Document]:
    release_notes_path = f"releases/v{read_package_version()}.md"

    def document_order(source: Path) -> tuple[int, str]:
        relative_source = source.relative_to(DOCS_DIR).as_posix()
        if relative_source in DOC_ORDER:
            order = DOC_ORDER.index(relative_source)
        elif relative_source == release_notes_path:
            order = len(DOC_ORDER)
        else:
            order = len(DOC_ORDER) + 1
        return order, source.as_posix().lower()

    sources = sorted(
        DOCS_DIR.rglob("*.md"),
        key=document_order,
    )
    documents = []
    for source in sources:
        relative = source.relative_to(DOCS_DIR)
        text = source.read_text(encoding="utf-8")
        key = relative.as_posix()
        stem = relative.with_suffix("").as_posix()
        section_id = f"doc-{slugify(stem.replace('/', '-'))}"
        group = (
            "Release Notes"
            if relative.parts[0] == "releases"
            else DOC_GROUPS.get(relative.name, "Reference")
        )
        documents.append(
            Document(
                source=source,
                relative_source=relative,
                section_id=section_id,
                title=document_title(source, text),
                group=None if key == "installation.md" else group,
            )
        )
    if not documents:
        raise RuntimeError(f"No Markdown files found in {DOCS_DIR}")
    return documents


def make_converter(section_id: str) -> markdown.Markdown:
    def prefixed_slugify(value: str, separator: str) -> str:
        heading_slug = slugify(value, separator)
        return f"{section_id}-{heading_slug}" if heading_slug else section_id

    return markdown.Markdown(
        extensions=["fenced_code", "tables", "sane_lists", "toc"],
        extension_configs={
            "toc": {
                "slugify": prefixed_slugify,
                "toc_depth": "2-4",
            }
        },
    )


def collect_subheadings(tokens: list[dict]) -> list[dict[str, str]]:
    headings = []
    for token in tokens:
        if token["level"] == 2:
            headings.append({"id": token["id"], "title": token["name"]})
        headings.extend(collect_subheadings(token.get("children", [])))
    return headings


def rewrite_markdown_links(
    rendered_html: str, source: Path, documents_by_source: dict[str, Document]
) -> str:
    docs_root = DOCS_DIR.resolve()

    def replace_attribute(match: re.Match[str]) -> str:
        url = html.unescape(match.group("url"))
        parsed = urlsplit(url)
        if not parsed.path.lower().endswith(".md"):
            return match.group(0)

        target = (source.parent / unquote(parsed.path)).resolve()
        try:
            relative_source = target.relative_to(docs_root).as_posix()
        except ValueError:
            return match.group(0)
        document = documents_by_source.get(relative_source)
        if document is None:
            return match.group(0)

        fragment = ""
        if parsed.fragment:
            fragment = f"-{slugify(unquote(parsed.fragment))}"
        rewritten_url = f"#{document.section_id}{fragment}"
        return (
            f'{match.group("attribute")}={match.group("quote")}'
            f'{html.escape(rewritten_url, quote=True)}{match.group("quote")}'
        )

    return LINK_ATTRIBUTE.sub(replace_attribute, rendered_html)


def render_sidebar(documents: list[Document]) -> str:
    groups: dict[str | None, list[Document]] = {}
    for document in documents:
        groups.setdefault(document.group, []).append(document)

    parts = []
    for group, items in groups.items():
        if group is None:
            parts.append('<div class="nav-group nav-top"><ul>')
            for item in items:
                parts.append(
                    f'<li class="nav-entry"><a href="#{item.section_id}" '
                    f'class="nav-link">{html.escape(item.title)}</a></li>'
                )
            parts.append("</ul></div>")
            continue

        group_id = f"group-{slugify(group)}"
        parts.append(f'<section class="nav-group" id="{group_id}">')
        parts.append(
            f'<button class="nav-group-btn" type="button" '
            f'data-group="{group_id}" aria-expanded="true">'
            f'<span class="nav-group-label">{html.escape(group)}</span>'
            '<span class="nav-chevron" aria-hidden="true">&#9662;</span></button>'
        )
        parts.append(f'<div class="nav-group-body" id="body-{group_id}"><ul>')
        for item in items:
            parts.append(
                f'<li class="nav-entry"><a href="#{item.section_id}" '
                f'class="nav-link">{html.escape(item.title)}</a>'
            )
            if item.headings:
                parts.append('<ul class="nav-sub">')
                for heading in item.headings:
                    parts.append(
                        f'<li class="nav-child"><a href="#{heading["id"]}" '
                        f'class="nav-link nav-sub-link">'
                        f'{html.escape(heading["title"])}</a></li>'
                    )
                parts.append("</ul>")
            parts.append("</li>")
        parts.append("</ul></div></section>")
    return "\n".join(parts)


def render_sections(
    documents: list[Document], documents_by_source: dict[str, Document]
) -> str:
    sections = []
    for index, document in enumerate(documents):
        converter = make_converter(document.section_id)
        source_text = document.source.read_text(encoding="utf-8")
        body = converter.convert(source_text)
        document.headings = collect_subheadings(converter.toc_tokens)
        body = rewrite_markdown_links(body, document.source, documents_by_source)
        section_class = "doc-section active" if index == 0 else "doc-section"
        intro_logo = (
            f'<pre class="intro-ascii-art" aria-hidden="true">'
            f"{html.escape(read_ascii_logo())}</pre>\n"
            if index == 0
            else ""
        )
        sections.append(
            f'<section class="{section_class}" id="{document.section_id}">\n'
            f"{intro_logo}{body}\n</section>"
        )
    return "\n".join(sections)


def render_page(template: str, documents: list[Document]) -> str:
    documents_by_source = {
        document.relative_source.as_posix(): document for document in documents
    }
    sections = render_sections(documents, documents_by_source)
    sidebar = render_sidebar(documents)
    first_document = documents[0]
    return (
        template.replace("__HOME_ANCHOR__", f"#{first_document.section_id}")
        .replace("__SIDEBAR__", sidebar)
        .replace("__SECTIONS__", sections)
        .replace("__VERSION__", html.escape(read_package_version()))
    )


def clean_output() -> None:
    output = OUTPUT_DIR.resolve()
    site_root = SITE_DIR.resolve()
    if output.parent != site_root:
        raise RuntimeError(f"Refusing to clean unexpected output directory: {output}")
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)


def generate() -> int:
    documents = collect_documents()
    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    page = render_page(template, documents)

    clean_output()
    (OUTPUT_DIR / "style.css").write_text(
        (SITE_DIR / "style.css").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (OUTPUT_DIR / "script.js").write_text(
        (SITE_DIR / "script.js").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (OUTPUT_DIR / "index.html").write_text(page, encoding="utf-8")
    return len(documents)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate the NightLink documentation website."
    )
    parser.parse_args()
    count = generate()
    print(f"Generated a single-page site with {count} documentation sections in {OUTPUT_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
