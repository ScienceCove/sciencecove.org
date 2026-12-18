// Viewer for /objects/<sha256> addresses. The site stores no files: this
// script downloads the bytes from Software Heritage, checks their SHA-256 in
// the browser, and shows the PDF only if the hash matches.
//
// There is no page at /objects/<sha256>, so GitHub Pages answers with
// 404.html, which loads this script. The page is still sent with HTTP status
// 404; browsers show it normally.
"use strict";

(() => {
  const match = /^\/objects\/([0-9a-f]{64})\/?$/.exec(location.pathname);
  if (!match) return;
  const sha256 = match[1];

  const SOURCES = [
    {
      name: "Software Heritage",
      home: "https://archive.softwareheritage.org/",
      url: (hash) => `https://archive.softwareheritage.org/api/1/content/sha256:${hash}/raw/`,
    },
  ];
  const MAX_BYTES = 256 * 1024 * 1024;

  const main = document.querySelector("main");
  document.title = `Object ${sha256.slice(0, 12)}… · Science Cove`;
  document.body.classList.add("viewer");
  main.replaceChildren();

  const el = (tag, props = {}, children = []) => {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...children);
    return node;
  };
  const heading = el("h1", { textContent: "Object" });
  const hashLine = el("p", { className: "hash" }, [el("code", { textContent: sha256 })]);
  const status = el("p", { className: "status", textContent: "Looking for this file…" });
  main.append(heading, hashLine, status);

  const say = (text) => {
    status.textContent = text;
  };

  async function download(source) {
    const response = await fetch(source.url(sha256));
    if (response.status === 404) return null;
    if (response.status === 429) throw new Error(`${source.name} is rate-limiting requests; try again later`);
    if (!response.ok) throw new Error(`${source.name} answered HTTP ${response.status}`);
    const total = Number(response.headers.get("content-length")) || 0;
    if (total > MAX_BYTES) throw new Error(`the file is too large to show here (${total} bytes)`);

    const reader = response.body.getReader();
    const chunks = [];
    let received = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.length;
      if (received > MAX_BYTES) throw new Error("the file is too large to show here");
      chunks.push(value);
      const share = total ? ` (${Math.round((100 * received) / total)}%)` : "";
      say(`Downloading from ${source.name}${share}…`);
    }
    const bytes = new Uint8Array(received);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.length;
    }
    return bytes;
  }

  async function hex(bytes) {
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  // `from` says where the bytes came from: a source, or null for a file the
  // visitor chose themselves.
  function show(bytes, from) {
    const isPdf = new TextDecoder().decode(bytes.subarray(0, 5)) === "%PDF-";
    // Only ever label the bytes as a PDF or as opaque data: a blob URL runs on
    // this site's origin, so an HTML label would let a file run scripts here.
    const blob = new Blob([bytes], { type: isPdf ? "application/pdf" : "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const name = `${sha256}${isPdf ? ".pdf" : ""}`;

    status.replaceChildren(
      el("strong", { textContent: "SHA-256 verified. " }),
      `${bytes.length.toLocaleString()} bytes `,
      ...(from ? ["from ", el("a", { href: from.home, textContent: from.name })] : ["from the file you chose"]),
      ". Science Cove doesn't host or vouch for this file; the hash only shows these are the exact bytes requested.",
    );
    const links = el("p", { className: "links" }, [
      ...(isPdf ? [el("a", { href: url, target: "_blank", rel: "noopener", textContent: "Open in a new tab" }), " · "] : []),
      el("a", { href: url, download: name, textContent: "Download" }),
    ]);
    main.append(links);
    if (isPdf) {
      main.append(el("iframe", { src: url, title: `PDF ${sha256}`, className: "pdf" }));
    } else {
      main.append(el("p", { textContent: "This file isn't a PDF, so it isn't shown here." }));
    }
  }

  async function run() {
    if (!window.isSecureContext || !crypto.subtle) {
      say("This page needs HTTPS to check the file's hash. Open it with https://.");
      return;
    }
    const problems = [];
    for (const source of SOURCES) {
      say(`Asking ${source.name}…`);
      try {
        const bytes = await download(source);
        if (bytes === null) {
          problems.push(`${source.name} doesn't have it`);
          continue;
        }
        say("Checking the SHA-256…");
        const actual = await hex(bytes);
        if (actual !== sha256) {
          problems.push(`${source.name} sent different bytes (SHA-256 ${actual}), which were discarded`);
          continue;
        }
        show(bytes, source);
        return;
      } catch (err) {
        problems.push(`${source.name}: ${err.message}`);
      }
    }
    say(`The file couldn't be fetched and verified automatically: ${problems.join("; ")}.`);
    offerManualCheck();
  }

  // Software Heritage shows browsers a bot check, which a script on another
  // site can't pass. The visitor can open the address themselves, pass the
  // check, and hand the downloaded file back here to be hashed and shown.
  function offerManualCheck() {
    const source = SOURCES[0];
    const input = el("input", { type: "file" });
    input.addEventListener("change", async () => {
      const file = input.files[0];
      if (!file) return;
      if (file.size > MAX_BYTES) {
        say("That file is too large to check here.");
        return;
      }
      say("Checking the SHA-256…");
      const bytes = new Uint8Array(await file.arrayBuffer());
      const actual = await hex(bytes);
      if (actual !== sha256) {
        say(`That file's SHA-256 is ${actual}, not the one requested, so it isn't shown.`);
        return;
      }
      manual.remove();
      show(bytes, null);
    });
    const manual = el("ol", { className: "manual" }, [
      el("li", {}, [
        el("a", { href: source.url(sha256), textContent: `Download it from ${source.name}` }),
        " (it may first check that you're not a bot).",
      ]),
      el("li", {}, ["Choose the downloaded file to check and show it: ", input]),
    ]);
    main.append(manual);
  }

  run();
})();
