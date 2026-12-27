const sidebar = document.querySelector("#sidebar");
const menuButton = document.querySelector(".mobile-menu-btn");
const search = document.querySelector("#nav-search");
const mainContent = document.querySelector("#main-content");
const downloadWrapper = document.querySelector("#downloadWrapper");
const downloadButton = document.querySelector("#downloadButton");
const downloadMenu = document.querySelector("#downloadMenu");
const downloadState = document.querySelector("#downloadState");
const repository = "Lokesh-Gopinath/NightLink";
const tagCollator = new Intl.Collator("en", {
  numeric: true,
  sensitivity: "base",
});

function parseVersion(tag) {
  const match = tag.match(
    /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/i
  );
  if (!match) return null;
  return {
    numbers: match.slice(1, 4).map(Number),
    prerelease: match[4] || "",
  };
}

function compareTags(left, right) {
  const leftVersion = parseVersion(left.name);
  const rightVersion = parseVersion(right.name);

  if (leftVersion && rightVersion) {
    for (let index = 0; index < 3; index += 1) {
      if (leftVersion.numbers[index] !== rightVersion.numbers[index]) {
        return rightVersion.numbers[index] - leftVersion.numbers[index];
      }
    }
    if (Boolean(leftVersion.prerelease) !== Boolean(rightVersion.prerelease)) {
      return leftVersion.prerelease ? 1 : -1;
    }
    return tagCollator.compare(
      rightVersion.prerelease,
      leftVersion.prerelease
    );
  }
  if (leftVersion) return -1;
  if (rightVersion) return 1;
  return tagCollator.compare(right.name, left.name);
}

async function fetchAllPages(resource) {
  let url = `https://api.github.com/repos/${repository}/${resource}?per_page=100`;
  const results = [];

  while (url) {
    const response = await fetch(url, {
      headers: { Accept: "application/vnd.github+json" },
    });
    if (!response.ok) {
      throw new Error(`GitHub returned HTTP ${response.status}`);
    }

    const page = await response.json();
    if (!Array.isArray(page)) {
      throw new Error("GitHub returned an unexpected response");
    }
    results.push(...page);

    const nextLink = response.headers
      .get("Link")
      ?.match(/<([^>]+)>;\s*rel="next"/);
    url = nextLink ? nextLink[1] : "";
  }

  return results;
}

function renderDownloadItems(tags, releases) {
  const releaseByTag = new Map(
    releases.map((release) => [release.tag_name, release])
  );
  const versions = [...tags].sort(compareTags);

  if (!versions.length) {
    downloadState.textContent = "No tagged versions are available.";
    return;
  }

  downloadState.remove();
  versions.forEach((tag, index) => {
    const release = releaseByTag.get(tag.name);
    const releaseZip = release?.assets?.find((asset) =>
      asset.name.toLowerCase().endsWith(".zip")
    );
    const href =
      releaseZip?.browser_download_url ||
      tag.zipball_url ||
      release?.html_url ||
      `https://github.com/${repository}/archive/refs/tags/${encodeURIComponent(tag.name)}.zip`;
    const label = releaseZip ? "Download ZIP" : "Source ZIP";

    const link = document.createElement("a");
    link.className = "download-menu-item";
    link.href = href;
    link.setAttribute("role", "listitem");
    link.setAttribute(
      "aria-label",
      `${tag.name}${index === 0 ? ", latest" : ""} - ${label}`
    );
    if (releaseZip) link.download = releaseZip.name;

    const tagLabel = document.createElement("span");
    tagLabel.className = "download-tag";
    tagLabel.textContent = tag.name;
    if (index === 0) {
      const badge = document.createElement("span");
      badge.className = "download-badge";
      badge.textContent = "Latest";
      tagLabel.appendChild(badge);
    }

    const meta = document.createElement("span");
    meta.className = "download-meta";
    meta.textContent = label;
    link.append(tagLabel, meta);
    downloadMenu.appendChild(link);
  });
}

async function loadDownloads() {
  if (downloadWrapper.dataset.loading) return;
  downloadWrapper.dataset.loading = "true";
  downloadState.textContent = "Loading available versions…";
  try {
    const [tags, releases] = await Promise.all([
      fetchAllPages("tags"),
      fetchAllPages("releases"),
    ]);
    renderDownloadItems(tags, releases);
    downloadWrapper.dataset.loaded = "true";
  } catch (error) {
    console.error("Could not load NightLink versions:", error);
    downloadState.textContent = "Could not load versions from GitHub. ";
    const retry = document.createElement("button");
    retry.className = "download-retry";
    retry.type = "button";
    retry.textContent = "Retry";
    retry.addEventListener("click", loadDownloads);
    downloadState.appendChild(retry);
  } finally {
    delete downloadWrapper.dataset.loading;
  }
}

if (downloadWrapper && downloadButton && downloadMenu && downloadState) {
  downloadButton.addEventListener("click", () => {
    const open = downloadWrapper.classList.toggle("open");
    downloadButton.setAttribute("aria-expanded", String(open));
    if (
      open &&
      !downloadWrapper.dataset.loaded &&
      !downloadWrapper.dataset.loading
    ) {
      loadDownloads();
    }
  });

  document.addEventListener("click", (event) => {
    if (!downloadWrapper.contains(event.target)) {
      downloadWrapper.classList.remove("open");
      downloadButton.setAttribute("aria-expanded", "false");
    }
  });
}

document.querySelectorAll(".nav-group-btn").forEach((button) => {
  button.addEventListener("click", () => {
    const group = document.getElementById(button.dataset.group);
    const expanded = button.getAttribute("aria-expanded") === "true";
    group.classList.toggle("collapsed", expanded);
    button.setAttribute("aria-expanded", String(!expanded));
  });
});

if (sidebar && menuButton) {
  menuButton.addEventListener("click", () => {
    const open = sidebar.classList.toggle("open");
    menuButton.setAttribute("aria-expanded", String(open));
  });

  mainContent.addEventListener("click", () => {
    sidebar.classList.remove("open");
    menuButton.setAttribute("aria-expanded", "false");
  });
}

if (search && sidebar) {
  search.addEventListener("input", () => {
    const query = search.value.trim().toLocaleLowerCase();
    sidebar.querySelectorAll(".nav-entry").forEach((entry) => {
      const link = entry.querySelector(":scope > a.nav-link");
      const children = [...entry.querySelectorAll(".nav-child")];
      const labelMatches = link.textContent.toLocaleLowerCase().includes(query);
      let childMatches = false;

      children.forEach((child) => {
        const matches = child.textContent.toLocaleLowerCase().includes(query);
        child.hidden = Boolean(query) && !labelMatches && !matches;
        childMatches ||= matches;
      });

      entry.hidden = Boolean(query) && !labelMatches && !childMatches;
    });

    sidebar.querySelectorAll(".nav-group:not(.nav-top)").forEach((group) => {
      const hasVisibleEntry = [...group.querySelectorAll(".nav-entry")].some(
        (entry) => !entry.hidden
      );
      group.hidden = Boolean(query) && !hasVisibleEntry;
    });
  });
}

const documentSections = [...document.querySelectorAll(".doc-section")];
const previousButton = document.querySelector("#pagePrevious");
const nextButton = document.querySelector("#pageNext");
const pageInfo = document.querySelector("#pageInfo");
const previousTitle = document.querySelector("#previousTitle");
const nextTitle = document.querySelector("#nextTitle");
const documentTitles = documentSections.map((section) => {
  const heading = section.querySelector("h1, h2");
  return heading ? heading.textContent.trim() : "";
});
let currentDocumentIndex = 0;
let lastLocationHash = window.location.hash;

function updateActiveLink() {
  const currentSection = documentSections[currentDocumentIndex];
  let currentHeading = null;
  const scrollPosition = window.scrollY + 90;

  currentSection?.querySelectorAll("h2[id]").forEach((heading) => {
    if (heading.offsetTop <= scrollPosition) currentHeading = heading;
  });

  document.querySelectorAll(".sidebar a.nav-link").forEach((link) => {
    const target = link.getAttribute("href")?.slice(1);
    const isActive =
      target === currentSection?.id || target === currentHeading?.id;
    link.classList.toggle("active", Boolean(isActive));
  });
}

function showDocument(index, { pushHistory = false, targetId = "" } = {}) {
  if (index < 0 || index >= documentSections.length) return;

  currentDocumentIndex = index;
  documentSections.forEach((section, sectionIndex) => {
    section.classList.toggle("active", sectionIndex === index);
  });

  previousButton.disabled = index === 0;
  nextButton.disabled = index === documentSections.length - 1;
  previousTitle.textContent = index > 0 ? documentTitles[index - 1] : "";
  nextTitle.textContent =
    index + 1 < documentSections.length ? documentTitles[index + 1] : "";
  pageInfo.textContent = `${index + 1} · ${documentSections.length}`;
  previousButton.setAttribute(
    "aria-label",
    index > 0 ? `Previous: ${documentTitles[index - 1]}` : "No previous guide"
  );
  nextButton.setAttribute(
    "aria-label",
    index + 1 < documentSections.length
      ? `Next: ${documentTitles[index + 1]}`
      : "No next guide"
  );

  const section = documentSections[index];
  const requestedTarget = targetId ? document.getElementById(targetId) : null;
  const target =
    requestedTarget?.closest(".doc-section") === section
      ? requestedTarget
      : section;
  if (pushHistory) {
    history.pushState(null, "", `#${target.id}`);
    lastLocationHash = window.location.hash;
  }

  if (target === section) {
    window.scrollTo(0, 0);
  } else {
    target.scrollIntoView();
  }
  updateActiveLink();
}

function syncDocumentFromHash() {
  if (window.location.hash === lastLocationHash) return;
  lastLocationHash = window.location.hash;
  const targetId = window.location.hash.slice(1);
  const target = document.getElementById(targetId);
  const section = target?.closest(".doc-section");
  const index = section
    ? documentSections.indexOf(section)
    : documentSections.findIndex((item) => item.id === targetId);
  showDocument(index < 0 ? 0 : index, {
    targetId: index < 0 ? "" : targetId,
  });
}

previousButton.addEventListener("click", () => {
  showDocument(currentDocumentIndex - 1, { pushHistory: true });
});
nextButton.addEventListener("click", () => {
  showDocument(currentDocumentIndex + 1, { pushHistory: true });
});

document.addEventListener("click", (event) => {
  const link = event.target.closest?.('a[href^="#"]');
  if (!link) return;

  const targetId = link.getAttribute("href").slice(1);
  const target = document.getElementById(targetId);
  const section = target?.closest(".doc-section");
  if (!section) return;

  const index = documentSections.indexOf(section);
  if (index < 0) return;

  event.preventDefault();
  showDocument(index, { pushHistory: true, targetId });
  if (sidebar.contains(link)) {
    sidebar.classList.remove("open");
    menuButton.setAttribute("aria-expanded", "false");
  }
});

window.addEventListener("popstate", syncDocumentFromHash);
window.addEventListener("hashchange", syncDocumentFromHash);
window.addEventListener("scroll", updateActiveLink, { passive: true });

const initialTargetId = window.location.hash.slice(1);
const initialTarget = document.getElementById(initialTargetId);
const initialSection = initialTarget?.closest(".doc-section");
const initialIndex = initialSection
  ? documentSections.indexOf(initialSection)
  : documentSections.findIndex((section) => section.id === initialTargetId);
showDocument(initialIndex < 0 ? 0 : initialIndex, {
  targetId: initialIndex < 0 ? "" : initialTargetId,
});
