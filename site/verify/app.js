// The "Verify a file" form on the home page. Visitors give files and links in any mix: works,
// their .cove files, or a whole Zenodo record. The page sorts them, pairs each .cove file
// with the work it signs (by SHA-256, so names don't matter), looks next to a link for a
// missing half, and asks on that item's row for anything still missing. Verify then checks
// every .cove file, as `sci-cove verify` does, with or without its work.
//
// The page's address can fill in links, which then wait for a click (so a link can't make a
// visitor's browser download from anywhere by itself):
//   /?link=<URL>&link=<URL>#verify
// A Zenodo record is checked at once: it only reaches Zenodo, ORCID and the block explorers.
//   /?zenodo=10.5281/zenodo.<id>#verify

import { equal } from "./bytes.js";
import { EXAMPLES } from "./examples.js";
import { fetchBio, fetchBlock } from "./fetch.js";
import {
  InputError,
  MAX_COVE_BYTES,
  MAX_WORK_BYTES,
  WORK_TOO_LARGE,
  classify,
  coveCandidates,
  coveName,
  download,
  downloadUrl,
  fileName,
  filesNextTo,
  isArxiv,
  isCoveName,
  once,
  pair,
  readFile,
  siblingUrl,
  zenodoFiles,
  zenodoRecord,
} from "./sources.js";
import { byline, needs, short, verify } from "./verify.js";

const LABELS = {
  valid: "Valid",
  invalid: "Invalid",
  pending: "Pending",
  uncertain: "Uncertain",
  "couldn't check": "Couldn't check",
};
const CHECK_NAMES = { file: "File", signature: "Signature", key: "Key", timestamp: "Timestamp" };

const form = document.getElementById("verify-form");
const status = document.getElementById("verify-status");
const results = document.getElementById("results");
const list = document.getElementById("sources");

const el = (tag, props = {}, children = []) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
};
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

// ---- What the visitor has given ------------------------------------------------------------

/**
 * Everything given so far, in order. Each item: { id, name, status: "loading" | "ready" |
 * "error", url (where it was downloaded from, or null), message (if error), looking (while
 * looking next to it) } plus, once ready, what classify() found.
 */
let items = [];
let nextId = 0;
const loading = new Set(); // promises of items still being read or looked next to
const downloads = new Map(); // URL -> promise of what classify() found there
let checking = false;
let statusIsNote = false; // the status line is a note about the list, kept until the next check

function changed() {
  if (!checking) {
    results.replaceChildren(); // the results no longer match the list
    if (!statusIsNote) status.textContent = "";
  }
  render();
}

/** Add an item to the list (just after `after`, if given) and return it. */
function newItem(fields, after = null) {
  const item = { id: nextId++, url: null, status: "loading", ...fields };
  const at = after ? items.indexOf(after) : -1;
  items.splice(at === -1 ? items.length : at + 1, 0, item);
  changed();
  return item;
}

function removeItem(item) {
  items = items.filter((i) => i !== item);
  changed();
}

/** Keep `task` (a promise) in `loading` until it settles, so Verify waits for it. */
function track(task) {
  loading.add(task);
  task.finally(() => loading.delete(task));
  return task;
}

const ready = () => items.filter((i) => i.status === "ready");
const groupWith = (item) => pair(ready()).find((g) => g.work === item || g.coves.includes(item));

/** The item already in the list that `item` repeats: the same work, or the same .cove file. */
function duplicateOf(item) {
  return ready().find(
    (other) =>
      other !== item &&
      other.kind === item.kind &&
      ((item.kind === "work" && other.sha256 === item.sha256) ||
        (item.kind === "cove" && equal(other.bytes, item.bytes))),
  );
}

/** Download and sort the file at `href`: once, however many items ask for it. */
const fetchSorted = (href, name, limit = MAX_WORK_BYTES) =>
  once(downloads, href, async () => classify(name, await download(href, href, limit, WORK_TOO_LARGE(name))));

/**
 * Add an item sorted by `read()`; for a link, then look next to it for its missing half.
 * `link`: the link the visitor gave that brings it, for sharing the check.
 */
function addItem(name, read, { url = null, link = null } = {}) {
  const item = newItem({ name, url, link });
  return track(
    (async () => {
      try {
        Object.assign(item, await read(), { status: "ready" });
      } catch (e) {
        const message = e instanceof InputError ? e.message : `Couldn't read it: ${e.message}`;
        Object.assign(item, { status: "error", message });
      }
      const same = item.status === "ready" && duplicateOf(item);
      if (same) {
        removeItem(item);
        if (!checking) {
          statusIsNote = true;
          status.textContent =
            same.name === item.name
              ? `${item.name} is already in the list.`
              : `${item.name} is the same file as ${same.name}, already in the list.`;
        }
        return;
      }
      changed();
      if (item.status === "ready" && url) await look(item);
    })(),
  );
}

function addFiles(files) {
  for (const file of files) {
    addItem(file.name, async () =>
      classify(file.name, await readFile(file, MAX_WORK_BYTES, WORK_TOO_LARGE(file.name))),
    );
  }
}

function addLink(text, { name = null, link = text.trim() } = {}) {
  let href;
  try {
    href = downloadUrl(text);
  } catch (e) {
    if (!(e instanceof InputError)) throw e;
    newItem({ name: text.trim(), status: "error", message: e.message });
    return Promise.resolve();
  }
  name ??= fileName(href);
  return addItem(name, () => fetchSorted(href, name), { url: href, link });
}

/** Add every link in `text` (separated by spaces or lines); a Zenodo record adds its files. */
function addLinks(text) {
  const links = text.split(/\s+/).filter(Boolean);
  return Promise.all(
    links.map((link) => {
      const record = zenodoRecord(link);
      return record ? addRecord(link, record) : addLink(link);
    }),
  );
}

/** A Zenodo record's .cove files; each then finds the work it's named for in the record. */
function addRecord(link, record) {
  const item = newItem({ name: link.trim(), kind: "record" });
  return track(
    (async () => {
      let coves;
      try {
        coves = (await zenodoFiles(record)).filter((f) => isCoveName(f.name));
        if (coves.length === 0) throw new InputError(`Zenodo record ${record.id} has no .cove files.`);
      } catch (e) {
        if (!(e instanceof InputError)) throw e;
        Object.assign(item, { status: "error", message: e.message });
        return changed();
      }
      removeItem(item);
      await Promise.all(coves.map((f) => addLink(f.url, { name: f.name, link: link.trim() })));
    })(),
  );
}

/**
 * Look next to a linked item for its missing half: beside a .cove file, the work it's named
 * for; beside a work, .cove files that sign it (in the same Zenodo record or GitHub folder).
 */
async function look(item) {
  let find;
  if (item.kind === "cove") {
    const named = coveName(item.name);
    if (!named || groupWith(item)?.work) return;
    find = () => addFound(item, siblingUrl(item.url, named.work), named.work, MAX_WORK_BYTES);
  } else if (item.kind === "work") {
    if (groupWith(item)?.coves.length) return;
    find = async () => {
      const candidates = coveCandidates(await filesNextTo(item.url), item.name);
      await Promise.all(candidates.map((f) => addFound(item, f.url, f.name, MAX_COVE_BYTES)));
    };
  } else {
    return;
  }
  item.looking = true;
  changed();
  try {
    await find();
  } catch (e) {
    if (!(e instanceof InputError)) throw e; // nothing found next to it: the prompt asks
  } finally {
    item.looking = false;
    changed();
  }
}

/**
 * Download a file found next to `source`; add it just after `source` only if they pair, by
 * SHA-256 or by name (a changed copy of the file then fails the file check).
 */
async function addFound(source, href, name, limit) {
  let found;
  try {
    found = await fetchSorted(href, name, limit);
  } catch (e) {
    if (e instanceof InputError) return;
    throw e;
  }
  const item = { name, url: href, link: source.link, status: "ready", ...found };
  const [work, cove] = source.kind === "work" ? [source, item] : [item, source];
  const pairs =
    work.kind === "work" &&
    cove.kind === "cove" &&
    (cove.contentSha256 === work.sha256 || coveName(cove.name)?.work === work.name);
  if (pairs && !duplicateOf(item)) newItem(item, source);
}

function takeLinks() {
  const text = form.links.value;
  form.links.value = "";
  return text;
}

// ---- The list of what's been given ----------------------------------------------------------

function render() {
  // Keep anything typed into a row's link box, as the list is redrawn when downloads finish.
  const typed = new Map([...list.querySelectorAll("input[data-key]")].map((i) => [i.dataset.key, i.value]));
  const focused = document.activeElement?.dataset?.key;

  const rows = [
    ...pair(ready()).map(groupRow),
    ...items.filter((i) => i.status !== "ready" || i.kind === "bad-cove").map(otherRow),
  ];
  list.replaceChildren(...rows);
  list.hidden = rows.length === 0;

  for (const input of list.querySelectorAll("input[data-key]")) {
    if (typed.has(input.dataset.key)) input.value = typed.get(input.dataset.key);
    if (input.dataset.key === focused) input.focus();
  }
  form.querySelector("button[type=submit]").disabled = checking;
}

function line(item, info) {
  const remove = el("button", {
    type: "button",
    className: "remove",
    textContent: "✕",
    title: `Remove ${item.name}`,
    ariaLabel: `Remove ${item.name}`,
  });
  remove.onclick = () => {
    // Keep the keyboard where it was: on the next row's ✕, else the Choose files button.
    const at = [...list.querySelectorAll("button.remove")].indexOf(remove);
    removeItem(item);
    const left = list.querySelectorAll("button.remove");
    (left[Math.min(at, left.length - 1)] ?? document.getElementById("choose-files")).focus();
  };
  return el("div", { className: "source-line" }, [
    el("span", { className: "source-name", textContent: item.name }),
    el("span", { className: "source-info", textContent: info }),
    remove,
  ]);
}

const note = (text) => el("p", { className: "needs", textContent: text });

/** The name the .cove files give the work they sign, if any. */
const namedWork = (coves) => coves.map((c) => coveName(c.name)?.work).find(Boolean);

/** A work with its .cove files, or .cove files whose work is missing, with what's needed. */
function groupRow({ sha256, work, coves }) {
  if (!work) {
    const named = namedWork(coves);
    const text = [
      "Needs the file it signs: ",
      ...(named ? [el("code", { textContent: named }), " "] : []),
      `(SHA-256 ${short(sha256)}). Without it, Verify still checks the signature, key and timestamp.`,
    ];
    return el("li", { className: "source" }, [
      ...coves.map((c) => line(c, `.cove · signer ${c.orcid}`)),
      coves.some((c) => c.looking)
        ? note(`Looking for ${named ?? "the file it signs"} next to it…`)
        : prompt(coves[0], text, "Choose file", false),
    ]);
  }
  const children = [line(work, `file · SHA-256 ${short(sha256)}`)];
  if (coves.length) {
    const info = (c) =>
      c.contentSha256 === sha256
        ? `signer ${c.orcid}`
        : `signer ${c.orcid} · signs a different file (SHA-256 ${short(c.contentSha256)})`;
    children.push(el("ul", { className: "source-coves" }, coves.map((c) => el("li", {}, [line(c, info(c))]))));
  } else if (work.looking) {
    children.push(note("Looking for its .cove files next to it…"));
  } else {
    const text =
      work.url && isArxiv(work.url)
        ? [
            "No .cove files found. arXiv rebuilds the PDFs it serves, so its copy usually isn't " +
              "the one the authors signed: look for a signed copy, e.g. on Zenodo, linked from the paper's arXiv page.",
          ]
        : [
            "No .cove files found for this file. Each author's is named ",
            el("code", { textContent: `${work.name}.<ORCID>.cove` }),
            ".",
          ];
    children.push(prompt(work, text, "Choose .cove files", true));
  }
  return el("li", { className: "source" }, children);
}

function otherRow(item) {
  if (item.status === "loading") {
    return el("li", { className: "source" }, [line(item, item.kind === "record" ? "reading the Zenodo record…" : "reading…")]);
  }
  const message = item.status === "error" ? item.message : `Couldn't read it: ${item.message}.`;
  return el("li", { className: "source source-problem" }, [line(item, message)]);
}

/** The ask on a row: choose files, or paste links, to add (paired by SHA-256 like any other). */
function prompt(item, text, chooseLabel, multiple) {
  const picker = el("input", { type: "file", multiple, hidden: true, onchange: () => addFiles(picker.files) });
  const link = el("input", {
    type: "url",
    inputMode: "url",
    placeholder: "or paste a link",
    autocomplete: "off",
    ariaLabel: `Link to add for ${item.name}`,
  });
  link.dataset.key = `link-${item.id}`;
  const addTyped = () => {
    if (!link.value.trim()) return;
    addLinks(link.value);
    link.value = "";
  };
  link.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault(); // add the link, rather than submit the whole form
      addTyped();
    }
  });
  return el("div", { className: "needs" }, [
    el("p", {}, text),
    el("div", { className: "needs-actions" }, [
      el("button", { type: "button", className: "secondary", textContent: chooseLabel, onclick: () => picker.click() }),
      picker,
      link,
      el("button", { type: "button", className: "secondary", textContent: "Add", onclick: addTyped }),
    ]),
  ]);
}

// ---- Checking --------------------------------------------------------------------------------

/** `replyTo`: the name of the work this one replies to, if it's in the list. */
function renderReport(name, report, by, replyTo) {
  // With `replyTo`, the first of the file check's details is the reply; the rest are hints.
  const details = (c) =>
    c.name === "file" && replyTo
      ? [`Replies to ${replyTo} (SHA-256 ${short(report.record.inReplyToSha256)})`, ...c.details.slice(1)]
      : c.details;
  const slug = report.result.replace(/\W+/g, "-");
  const checks = el(
    "dl",
    { className: "checks" },
    report.checks.flatMap((c) => [
      el("dt", {}, [
        CHECK_NAMES[c.name] ?? c.name,
        " ",
        el("span", { className: `outcome outcome-${c.outcome.replace(/\W+/g, "-")}`, textContent: c.outcome }),
      ]),
      el("dd", {}, [
        el("p", { textContent: c.summary }),
        ...(details(c).length ? [el("ul", {}, details(c).map((d) => el("li", { textContent: d })))] : []),
      ]),
    ]),
  );
  return el("article", { className: `report result-${slug}` }, [
    el("h4", {}, [el("span", { className: "result", textContent: LABELS[report.result] ?? report.result }), " ", by]),
    el("p", { className: "cove-name" }, [el("code", { textContent: name })]),
    checks,
  ]);
}

/** E.g. "Checked 2 .cove files: 1 valid, 1 couldn't check." Every result is counted. */
export function summary(reports) {
  const counts = Object.keys(LABELS).map((result) => [
    result,
    reports.filter((r) => r.result === result).length,
  ]);
  const parts = counts.filter(([result, n]) => n > 0 || result === "valid").map(([r, n]) => `${n} ${r}`);
  return `Checked ${plural(reports.length, ".cove file")}: ${parts.join(", ")}.`;
}

async function run() {
  checking = true;
  statusIsNote = false;
  render();
  results.replaceChildren();
  try {
    addLinks(takeLinks());
    status.textContent = "Getting the files…";
    while (loading.size) await Promise.all([...loading]);

    const groups = pair(ready()).filter((g) => g.coves.length);
    if (groups.length === 0) {
      status.textContent = items.length
        ? "Nothing to check yet: add the .cove files."
        : "Add a file and its .cove files, or paste links to them.";
      return;
    }

    // Start every signer's ORCID and Bitcoin block lookups at once, each only once.
    const coves = groups.flatMap((g) => g.coves);
    const needed = new Map(await Promise.all(coves.map(async (c) => [c, await needs(c.bytes)])));
    const bios = new Map(); // ORCID iD -> promise of its bio
    const blocks = new Map(); // height -> promise of its block
    for (const need of needed.values()) {
      if (need.orcid && !bios.has(need.orcid)) bios.set(need.orcid, fetchBio(need.orcid));
      for (const height of need.blocks) {
        if (!blocks.has(height)) blocks.set(height, fetchBlock(height));
      }
    }

    const reports = [];
    for (const { sha256, work, coves } of groups) {
      const title = work ? work.name : `${namedWork(coves) ?? `File with SHA-256 ${short(sha256)}`} (not given)`;
      const heading = el("h3", { textContent: title });
      const section = el("section", { className: "work-results" }, [heading]);
      results.append(section);
      const groupReports = [];
      for (const cove of coves) {
        status.textContent = `Checking ${cove.name}…`;
        const need = needed.get(cove);
        const bio = need.orcid ? await bios.get(need.orcid) : null;
        const fetched = new Map(await Promise.all(need.blocks.map(async (h) => [h, await blocks.get(h)])));
        const report = await verify(work ? sha256 : null, cove.bytes, bio, fetched);
        groupReports.push(report);
        const by = report.orcid ? await byline(report, bio) : "";
        const replyTo = report.record?.inReplyToSha256 && ready().find((i) => i.sha256 === report.record.inReplyToSha256);
        section.append(renderReport(cove.name, report, by, replyTo?.name));
      }
      const valid = groupReports.filter((r) => r.result === "valid").length;
      heading.append(
        el("span", { className: "work-count", textContent: ` ${valid} of ${plural(groupReports.length, "signer")} valid` }),
      );
      reports.push(...groupReports);
    }
    status.textContent = summary(reports);
    const share = shareUrl(groups);
    if (share) {
      results.prepend(
        el("p", { className: "share" }, ["Link to this check: ", el("a", { href: share, textContent: share })]),
      );
    }
  } catch (e) {
    status.textContent = e instanceof InputError ? e.message : `Something went wrong while checking: ${e.message}`;
  } finally {
    checking = false;
    render();
  }
}

/**
 * A link that brings back the files checked, if they all came from links (not chosen files).
 * One Zenodo record is checked as soon as the link is opened; other links wait for Verify.
 */
function shareUrl(groups) {
  const checked = groups.flatMap((g) => (g.work ? [g.work, ...g.coves] : g.coves));
  if (checked.some((i) => !i.link)) return null;
  const links = [...new Set(checked.map((i) => i.link))];
  const params =
    links.length === 1 && zenodoRecord(links[0])
      ? new URLSearchParams({ zenodo: links[0] })
      : new URLSearchParams(links.map((l) => ["link", l]));
  return `${location.origin}${location.pathname}?${params}#verify`;
}

// ---- Setting up the form ----------------------------------------------------------------------

function showExamples() {
  if (EXAMPLES.length === 0) return;
  const list = el(
    "ul",
    { className: "examples" },
    EXAMPLES.map((example) => {
      const params = new URLSearchParams(example.links.map((l) => ["link", l]));
      const link = el("a", { href: `?${params}#verify`, textContent: example.label });
      link.addEventListener("click", (event) => {
        event.preventDefault();
        items = [];
        changed();
        addLinks(example.links.join("\n"));
        run(); // the visitor chose this example
      });
      return el("li", {}, [link, example.description ? ` ${example.description}` : ""]);
    }),
  );
  const heading = el("h3", { textContent: "Try an example" });
  form.after(el("div", { className: "examples-box" }, [heading, list]));
}

function setUpDropping() {
  const zone = document.getElementById("dropzone");
  const picker = form.files;
  document.getElementById("choose-files").addEventListener("click", () => picker.click());
  picker.addEventListener("change", () => {
    addFiles(picker.files);
    picker.value = "";
  });
  // Drop anywhere on the form, so it's easy to hit.
  let depth = 0;
  form.addEventListener("dragenter", (event) => {
    if (!event.dataTransfer?.types.includes("Files")) return;
    depth++;
    zone.classList.add("dragging");
  });
  form.addEventListener("dragleave", () => {
    if (--depth <= 0) {
      depth = 0;
      zone.classList.remove("dragging");
    }
  });
  form.addEventListener("dragover", (event) => event.preventDefault());
  form.addEventListener("drop", (event) => {
    event.preventDefault();
    depth = 0;
    zone.classList.remove("dragging");
    if (event.dataTransfer?.files.length) addFiles(event.dataTransfer.files);
  });
}

if (form) {
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    run();
  });
  document.getElementById("add-links").addEventListener("click", () => addLinks(takeLinks()));
  setUpDropping();
  showExamples();
  render();

  const params = new URLSearchParams(location.search);
  const zenodo = params.get("zenodo");
  const links = params.getAll("link");
  if (zenodo && zenodoRecord(zenodo)) {
    addLinks(zenodo);
    run(); // reaches only Zenodo, ORCID and the block explorers
  } else if (links.length) {
    form.links.value = links.join("\n");
    status.textContent = "Filled in from the link. Check the links, then press Add or Verify.";
  }
}
