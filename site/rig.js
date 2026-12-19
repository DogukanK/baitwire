// The rig at the top of the page, set moving: baits on a wire over water, a
// bell at the reader's end, and a fish for the attack agent. A bite pulls the
// wire down, the pull runs along it, and the bell rings when it arrives: only
// then is the alert there, and it leaves again before the next bite.
// Without this file, or when less motion is asked for, the rig hangs still,
// with its alert shown.
(() => {
  const rig = document.querySelector(".rig");
  const less = matchMedia("(prefers-reduced-motion: reduce)");
  if (!rig || less.matches) return;

  const STEP = 1 / 240; // seconds of one step of the physics
  const NODES = 80;     // of the wire
  const LINKS = 12;     // of each line
  const CROSSING = 1.4; // seconds a pull takes from one end of the wire to the other
  const HEAD = 48;      // pixels of the drawing above the rig, for a wire that swings up

  const draw = (tag, attrs, parent) => {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const k in attrs) el.setAttribute(k, attrs[k]);
    parent.append(el);
    return el;
  };
  const scene = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  scene.setAttribute("class", "scene");
  scene.setAttribute("aria-hidden", "true");
  rig.prepend(scene);
  const fade = draw("linearGradient", { id: "wet", gradientUnits: "userSpaceOnUse", x1: 0, y1: 0, x2: 0 }, draw("defs", {}, scene));
  const dry = draw("stop", { "stop-color": "#0B2A2D" }, fade), wet = draw("stop", { "stop-color": "#9DBFBD" }, fade);
  const swell = draw("path", { class: "swell" }, scene), sea = draw("path", { class: "water-line" }, scene);
  const fishEl = draw("g", { class: "fish" }, scene);
  const tail = draw("path", { d: "M-72 0-104-19C-97-6-97 6-104 19Z" }, fishEl);
  draw("path", { d: "M-30-17C-42-31-58-31-64-25L-58-12ZM-36 14C-42 24-52 27-58 26L-52 12Z" }, fishEl);
  draw("path", { d: "M0 1C-9-15-38-25-78-4V4C-38 23-10 14 0 1Z" }, fishEl);
  draw("circle", { cx: -17, cy: -5, r: 3.2, class: "eye" }, fishEl);
  const wireEl = draw("path", { class: "cable" }, scene);

  const bellEl = rig.querySelector(".bell"), clapper = bellEl.querySelector(".clapper");
  const alertEl = rig.querySelector(".alert");
  const baits = [...rig.querySelectorAll(".lure")].map((el, i) => ({
    el, i, spoon: el.querySelector("svg"), tag: el.querySelector("code"), path: draw("path", { class: "thread" }, scene), bitten: -9,
  }));

  let W = 0, H = 0, surface = 0, dx = 1, speed = 1, time = 0;
  let sway = 1;                                    // of the baits: less on a narrow screen
  let live = [];                                   // the baits this width has room for
  const u = new Float64Array(NODES), v = new Float64Array(NODES), load = new Float64Array(NODES);
  const bell = { at: 0, angle: 0, spin: 0, lag: 0 };
  const BODY = 45;                                 // pixels from the middle of the fish, which x and y are, to its nose
  const fish = { x: -165, y: 0, vx: 60, vy: 0, face: 1, wag: 0, size: 1, state: "roam", until: 0, turn: 0, goal: null, bait: null };
  let pending = null;                              // the bite whose pull is on its way to the bell
  const SHOWN = 6;                                 // seconds an alert stays once the bell has rung
  let gone = 0;                                    // when the alert that is shown leaves

  const sag = (x) => 4 + 32 * (x / W) * (1 - x / W);
  const wireY = (i) => sag(i * dx) + u[i];
  const between = (a, b) => a + Math.random() * (b - a);

  // layout reads the places from the style sheet, so both agree at every width.
  function layout() {
    const rem = parseFloat(getComputedStyle(document.documentElement).fontSize);
    W = rig.clientWidth; H = rig.clientHeight; surface = 4.5 * rem;
    dx = W / (NODES - 1); speed = W / CROSSING;
    scene.setAttribute("viewBox", `0 ${-HEAD} ${W} ${H + HEAD}`);
    fade.setAttribute("y2", H);
    dry.setAttribute("offset", surface / H); wet.setAttribute("offset", surface / H);
    live = baits.filter((b) => {
      const style = getComputedStyle(b.el), shown = style.display !== "none";
      b.path.style.display = shown ? "" : "none";
      if (!shown) return false;
      b.node = Math.round(parseFloat(style.getPropertyValue("--x")) / 100 * (NODES - 1));
      const top = sag(b.node * dx), length = parseFloat(style.getPropertyValue("--d")) * rem;
      b.link = length / LINKS;
      b.p = Array.from({ length: LINKS + 1 }, (_, k) => ({ x: b.node * dx, y: top + k * b.link, ox: b.node * dx, oy: top + k * b.link }));
      b.angle = 0; b.tx = b.node * dx; b.ty = top + length;
      return true;
    });
    const right = parseFloat(getComputedStyle(bellEl).right);
    bell.at = Math.min(NODES - 2, Math.round((W - right - 23) / dx));
    fish.size = W < 640 ? 0.72 : 1;
    fish.y = Math.min(fish.y || between(surface + 90, H - 60), H - 60);
    fish.goal = null;
    if (!live.includes(fish.bait)) { fish.state = "roam"; fish.bait = null; } // it may have hunted one that is now hidden
    sway = Math.min(1, Math.max(0.35, W / 1200));
    paint(1);
  }

  // pull is how hard a bite draws on the line, seconds after it began.
  const pull = (s) => (s < 0 || s > 1.1 ? 0 : s < 0.16 ? 1 : s < 0.34 ? 0 : s < 0.46 ? 0.7 : s < 0.64 ? 0 : s < 0.78 ? 0.85 : s < 1 ? 0 : 0.35);

  function bite(b) {
    if (time - b.bitten < 1.4) return;
    b.bitten = time;
    b.side = b.node < NODES / 2 ? 1 : -1;        // first towards the middle, away from the edge
    pending = { bait: b, due: time + CROSSING * Math.abs(bell.at - b.node) / NODES + 0.1 };
  }

  function step() {
    time += STEP;
    load.fill(0);
    for (const b of live) {
      const f = 14000 * pull(time - b.bitten);
      load[b.node] += f * 0.6; load[b.node - 1] += f * 0.2; load[b.node + 1] += f * 0.2;
    }
    // The wire: a damped string, with a little wind.
    const c2 = (speed / dx) ** 2;
    for (let i = 1; i < NODES - 1; i++) {
      const s = i / NODES;
      const wind = 250 * Math.sin(8.8 * s - 1.2 * time) + 380 * Math.sin(17 * s + 1.9 * time);
      v[i] += STEP * (c2 * (u[i - 1] - 2 * u[i] + u[i + 1]) - 2.1 * v[i] - 5 * u[i] + wind + load[i]);
    }
    for (let i = 1; i < NODES - 1; i++) u[i] += STEP * v[i];

    // The lines: links that keep their length, the first held by the wire.
    for (const b of live) {
      const tug = pull(time - b.bitten), p = b.p;
      p[0].x = b.node * dx; p[0].y = wireY(b.node);
      for (let k = 1; k <= LINKS; k++) {
        const q = p[k], end = k === LINKS, under = q.y > surface;
        const flow = Math.sin(0.8 * time + 0.011 * q.y + 1.9 * b.i) + 0.6 * Math.sin(2.1 * time + 0.035 * q.y + b.i);
        let ax = under ? flow * sway * (end ? 34 : 330) : 0, ay = end ? 1800 : under ? 60 : 500;
        if (end) { ax += b.side * 4200 * sway * tug * Math.sin(30 * time) || 0; ay += 5200 * tug; }
        const keep = 1 - STEP * (under ? (end ? 2.4 : 7) : 0.8);
        const nx = q.x + (q.x - q.ox) * keep + ax * STEP * STEP, ny = q.y + (q.y - q.oy) * keep + ay * STEP * STEP;
        q.ox = q.x; q.oy = q.y; q.x = nx; q.y = ny;
      }
      for (let n = 0; n < 14; n++) {
        for (let k = 1; k <= LINKS; k++) {
          const a = p[k - 1], q = p[k], ex = q.x - a.x, ey = q.y - a.y, d = Math.hypot(ex, ey) || 1;
          const wa = k === 1 ? 0 : 1, wq = k === LINKS ? 0.2 : 1, f = (d - b.link) / d / (wa + wq);
          a.x += ex * f * wa; a.y += ey * f * wa; q.x -= ex * f * wq; q.y -= ey * f * wq;
        }
      }
    }
    // The bell: a pendulum that the wire's movement swings.
    bell.spin += STEP * (-115 * bell.angle - 1.7 * bell.spin + 0.3 * v[bell.at]);
    bell.angle = Math.max(-0.6, Math.min(0.6, bell.angle + STEP * bell.spin));
    bell.lag += STEP * 9 * (bell.angle - bell.lag);
  }

  // hook is where a bait's hook hangs.
  const hook = (b) => ({ x: b.p[LINKS].x - 58 * Math.sin(b.angle), y: b.p[LINKS].y + 58 * Math.cos(b.angle) });

  function swim(dt) {
    const f = fish;
    if (f.state === "roam" && time > f.until && live.length) {
      const others = live.filter((b) => b !== f.bait);
      f.bait = f.bait ? others[Math.floor(Math.random() * others.length)] || live[0] : live.find((b) => b.el.matches(".bite")) || live[0];
      f.state = "hunt"; f.until = time + 12;
    }
    let to = f.goal, pace = 62;
    if (f.state === "hunt") {
      // It bites from the left, as the bait's name hangs to its right: from there it first swims round below.
      const h = hook(f.bait), behind = f.x > h.x - BODY * f.size + 12;
      to = { x: h.x - BODY * f.size - (behind ? 90 : 0), y: h.y + (behind ? 55 : 0) }; pace = 150;
      if (!behind && f.face > 0.8 && Math.hypot(to.x - f.x, to.y - f.y) < 10) { bite(f.bait); f.state = "held"; f.until = time + 1.1; }
      else if (time > f.until) { f.state = "roam"; f.until = time + 3; }
    }
    if (f.state === "held") {
      const h = hook(f.bait), lean = 0.17 * Math.sin(f.wag);
      f.x += (h.x - BODY * f.size * Math.cos(lean) - f.x) * 0.5; f.y += (h.y - BODY * f.size * Math.sin(lean) - f.y) * 0.5;
      f.wag += dt * 34;
      if (time > f.until) {
        f.state = "flee"; f.until = time + 1.6;
        f.vx = -330; f.vy = 60; f.turn = time + 0.3; // backwards off the hook, and only then round
      }
    } else {
      if (f.state === "flee") {
        to = { x: f.x + Math.sign(f.vx) * 400, y: H - 70 }; pace = 300;
        if (time > f.until) { f.state = "roam"; f.until = time + between(6, 10); f.goal = null; }
      }
      if (f.state === "roam" && (!f.goal || Math.hypot(f.goal.x - f.x, f.goal.y - f.y) < 40)) {
        f.goal = { x: f.x > W / 2 ? between(-60, W * 0.3) : between(W * 0.7, W + 60), y: between(surface + 70, H - 45) };
        to = f.goal;
      }
      if (!to) to = f.goal;
      const ex = to.x - f.x, ey = to.y - f.y, d = Math.hypot(ex, ey) || 1, go = Math.min(pace, d * 2.2 + 25), ease = Math.min(1, dt * 2.6);
      f.vx += (ex / d * go - f.vx) * ease; f.vy += (ey / d * go - f.vy) * ease;
      f.x = Math.max(-160, Math.min(W + 160, f.x + f.vx * dt));
      f.y = Math.max(surface + 34, Math.min(H - 24, f.y + f.vy * dt));
      f.wag += dt * (3.5 + Math.hypot(f.vx, f.vy) * 0.055);
      if (time > f.turn) f.face += (Math.sign(f.vx || 1) - f.face) * Math.min(1, dt * 6);
    }
    const held = f.state === "held";
    const wide = (f.face < 0 ? -1 : 1) * Math.max(0.35, Math.abs(f.face)); // a fish has a thickness: it never turns through nothing
    const tilt = held ? 9.7 * Math.sin(f.wag) : Math.max(-28, Math.min(28, Math.atan2(f.vy, Math.abs(f.vx) + 30) * 57.3));
    fishEl.setAttribute("transform", `translate(${f.x.toFixed(1)} ${f.y.toFixed(1)}) scale(${(wide * f.size).toFixed(3)} ${f.size}) rotate(${tilt.toFixed(1)}) translate(${BODY} 0)`);
    tail.setAttribute("transform", `rotate(${((held ? 26 : 17) * Math.sin(f.wag)).toFixed(1)} -74 0)`);
  }

  // curve joins points smoothly, through the middle of each pair.
  function curve(points) {
    let d = `M${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
    for (let i = 1; i < points.length - 1; i++) {
      const a = points[i], b = points[i + 1], last = i === points.length - 2;
      d += `Q${a.x.toFixed(1)} ${a.y.toFixed(1)} ${(last ? b.x : (a.x + b.x) / 2).toFixed(1)} ${(last ? b.y : (a.y + b.y) / 2).toFixed(1)}`;
    }
    return d;
  }

  function waves(el, lift, a, long, pace) {
    let d = `M0 ${H}`;
    for (let x = 0; x <= W + 12; x += 12) {
      d += `L${x} ${(surface - lift + a * Math.sin(x / long + pace * time) + a * 0.5 * Math.sin(x / (long * 0.43) - pace * 1.4 * time)).toFixed(1)}`;
    }
    el.setAttribute("d", `${d}V${H}Z`);
  }

  function paint(dt) {
    waves(swell, 7, 4, 62, -0.7);
    waves(sea, 1, 3.2, 44, 0.9);
    wireEl.setAttribute("d", curve(Array.from(u, (_, i) => ({ x: i * dx, y: wireY(i) }))));
    for (const b of live) {
      const end = b.p[LINKS], from = b.p[LINKS - 2];
      const lean = Math.atan2(from.x - end.x, end.y - from.y) * 0.9;
      b.angle += (lean - b.angle) * Math.min(1, dt * 12);
      b.tx += (end.x - b.tx) * Math.min(1, dt * 9); b.ty += (end.y - b.ty) * Math.min(1, dt * 9);
      b.tx = Math.max(b.tx, end.x - 4 + 30 * Math.max(0, -Math.sin(b.angle))); // the tag trails, but never over its bait
      b.path.setAttribute("d", curve(b.p));
      b.el.style.transform = `translate(${end.x.toFixed(1)}px, ${end.y.toFixed(1)}px)`;
      b.spoon.style.transform = `rotate(${b.angle.toFixed(3)}rad) scaleX(${(0.86 + 0.14 * Math.cos(1.6 * time + 2 * b.i)).toFixed(3)})`;
      b.tag.style.transform = `translate(${(b.tx - end.x).toFixed(1)}px, ${(b.ty - end.y).toFixed(1)}px)`;
    }
    bellEl.style.transform = `translateY(${(wireY(bell.at) - 4).toFixed(1)}px) rotate(${bell.angle.toFixed(3)}rad)`;
    clapper.style.transform = `rotate(${((bell.lag - bell.angle) * 0.9).toFixed(3)}rad)`;
    if (pending && time > pending.due) {
      const opened = pending.bait.el.matches(".wide"), name = pending.bait.tag.textContent;
      const path = name.endsWith("/") ? name + "config.py" : name; // a folder holds no token, the file in it does
      alertEl.lastElementChild.textContent = path;
      alertEl.querySelector("span").textContent = opened ? " used a fake token on " : " used the fake token from ";
      alertEl.classList.remove("rung"); void alertEl.offsetWidth; alertEl.classList.add("rung", "on");
      gone = time + SHOWN;
      pending = null;
    }
    if (gone && time > gone) { alertEl.classList.remove("on"); gone = 0; }
  }

  let last = 0, owed = 0, frame = 0, seen = true, paused = false;
  function tick(now) {
    const dt = Math.min(0.1, (now - last) / 1000 || STEP);
    last = now; owed += dt;
    while (owed >= STEP) { step(); owed -= STEP; }
    swim(dt); paint(dt);
    frame = requestAnimationFrame(tick);
  }
  function run() {
    cancelAnimationFrame(frame);
    if (seen && !paused) { last = performance.now(); frame = requestAnimationFrame(tick); }
  }

  rig.classList.add("live", "timed"); // timed: this script shows the alert and takes it away
  layout();
  while (time < 1.5) step(); // the wind has been blowing for a while, so nothing starts with a jolt
  bell.angle = bell.spin = bell.lag = 0;
  paint(1);
  fish.until = time + 0.6;
  for (const b of baits) b.el.addEventListener("focus", () => { if (b.el.matches(":focus-visible")) bite(b); }); // not a click's: the bait would leave the pointer
  const still = document.createElement("button");
  still.type = "button"; still.className = "still"; still.textContent = "Pause the water";
  still.addEventListener("click", () => { paused = !paused; still.textContent = paused ? "Let it run" : "Pause the water"; run(); });
  rig.append(still);
  less.addEventListener("change", () => { if (less.matches && !paused) still.click(); });
  new ResizeObserver(() => { if (rig.clientWidth !== W || rig.clientHeight !== H) layout(); }).observe(rig);
  new IntersectionObserver(([e]) => { seen = e.isIntersecting; run(); }).observe(rig);

  // The menu's links scroll there, but only once the fonts are in: the text
  // moves as they arrive, and a page opened at #results would stop beside it.
  addEventListener("load", () => document.fonts.ready.then(() => document.documentElement.classList.add("settled")));
})();
