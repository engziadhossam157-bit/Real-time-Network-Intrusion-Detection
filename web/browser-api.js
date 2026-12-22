/* The browser version's "server": answers the dashboard's /api/... requests
   in the page itself, using nids.js. The dashboard (index.html) is the same
   file as the Python app's templates/index.html. */
(function () {
  "use strict";
  const realFetch = window.fetch.bind(window);
  const engine = new NIDS.Engine();
  let samples = [];
  let loading = null;

  async function gunzip(buf) {
    const b = new Uint8Array(buf);
    if (b[0] !== 0x1f || b[1] !== 0x8b) return buf;  // the host already unzipped it
    const stream = new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"));
    return new Response(stream).arrayBuffer();
  }

  async function get(path, kind) {
    const r = await realFetch(path);
    if (!r.ok) throw new Error(`Could not load ${path} (${r.status}).`);
    return kind === "json" ? r.json() : r.arrayBuffer();
  }

  function load() {
    if (!loading) {
      engine.notice = "Loading the model (about 3 MB)...";
      loading = (async () => {
        const [meta, gz, demo, list] = await Promise.all([
          get("model/forest.json", "json"), get("model/forest.bin.gz"),
          get("model/demo_flows.json", "json"), get("samples/index.json", "json"),
        ]);
        engine.setModel(new NIDS.Forest(meta, await gunzip(gz)), demo);
        samples = list;
        engine.notice = null;
      })().catch(e => {
        engine.notice = null;
        engine.error = "Could not load the model: " + e.message;
        loading = null;
        throw e;
      });
    }
    return loading;
  }

  async function start(body) {
    await load();
    if (body.mode === "pcap") {
      let buffer;
      if (body.pcap === "__upload__") {
        if (!window.NIDS_UPLOAD) throw new Error("Choose a capture file first.");
        buffer = window.NIDS_UPLOAD.data;
      } else {
        if (!samples.includes(body.pcap)) throw new Error("Pick one of the sample captures.");
        buffer = await get("samples/" + encodeURIComponent(body.pcap));
      }
      engine.startReplay(NIDS.readCapture(buffer));
    } else if (body.mode === "demo") {
      engine.startDemo(Math.min(1000, Math.max(10, parseInt(body.speed, 10) || 200)));
    } else {
      throw new Error("Live capture needs the app on your own computer: a web page cannot capture packets.");
    }
  }

  const reply = (data, status = 200) =>
    new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });

  window.fetch = async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input.url, location.href);
    if (url.origin !== location.origin || !url.pathname.startsWith("/api/")) return realFetch(input, init);
    const body = init.body ? JSON.parse(init.body) : {};
    switch (url.pathname) {
      case "/api/config":
        try { await load(); } catch (e) { /* shown through state().error */ }
        return reply({ public: true, web: true, samples });
      case "/api/state":
        return reply(engine.state());
      case "/api/interfaces":
        return reply([]);
      case "/api/wifi":
        return reply({ available: false, error: "Not available in the browser version.", networks: [],
                       warnings: [], access_points: 0, connected: null, updated: "" });
      case "/api/start":
        try { await start(body); return reply({ ok: true }); }
        catch (e) { return reply({ ok: false, error: e.message }, 400); }
      case "/api/stop":
        engine.stop();
        return reply({ ok: true });
      case "/api/threshold":
        engine.threshold = Math.min(0.99, Math.max(0.3, Number(body.value) || 0.6));
        return reply({ ok: true, threshold: engine.threshold });
      default:
        return reply({ error: "Not found" }, 404);
    }
  };

  // Start the demo straight away, like the online server does.
  load().then(() => engine.startDemo(200)).catch(() => {});
})();
