/* M&K Nexus Cloud — Enterprise Shared Telemetry & Security Client (static/script.js)
 * Zero-warning ES6 build compatible with all 11 templates & VS Code linters.
 */
(function () {
  "use strict";

  if (window._MKNEXUS_SCRIPT_LOADED_) {
    return;
  }
  window._MKNEXUS_SCRIPT_LOADED_ = true;

  var g = function (id) {
    return document.getElementById(id);
  };

  var esc = function (s) {
    var str = s === null || s === undefined ? "" : String(s);
    return str.replace(/[&<>"']/g, function (c) {
      var map = {
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
      };
      return map[c] || c;
    });
  };

  var formatVaultMessage = function (raw) {
    var safe = esc(raw);
    return safe
      .split("[REDACTED]")
      .join(
        '<span class="px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-400/30 text-emerald-300 font-mono text-[11px]">[REDACTED]</span>'
      );
  };

  var COL = {
    INFO: "text-cyan-300",
    DEBUG: "text-slate-400",
    WARNING: "text-amber-300",
    ERROR: "text-red-400",
    CRITICAL: "text-red-300 font-bold",
    SECURITY: "text-fuchsia-300 font-semibold",
    OTHER: "text-slate-300"
  };

  var csrf = function () {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  };

  /* ----- 1. Global Flash Toast Auto-Dismiss (6s) ----- */
  document.querySelectorAll(".fixed.top-4 > div, [data-flash-toast]").forEach(function (toast) {
    if (toast.dataset.timerBound) {
      return;
    }
    toast.dataset.timerBound = "1";
    setTimeout(function () {
      toast.style.opacity = "0";
      toast.style.transition = "opacity 300ms ease";
      setTimeout(function () {
        if (toast.parentNode) {
          toast.parentNode.removeChild(toast);
        }
      }, 320);
    }, 6000);
  });

  /* ----- 2. Signup / Reset Password Strength Meter Fallback ----- */
  if (!window.p1 && g("p1") && g("p2") && g("f")) {
    var a1 = g("p1");
    var a2 = g("p2");
    var bar = g("bar");

    if (bar && !a1.dataset.bound) {
      a1.dataset.bound = "1";
      a1.addEventListener("input", function () {
        var s = 0;
        var v = a1.value;
        if (v.length >= 8) s += 1;
        if (/[A-Z]/.test(v)) s += 1;
        if (/\d/.test(v)) s += 1;
        if (/\W/.test(v)) s += 1;
        var colors = ["bg-red-500", "bg-red-500", "bg-amber-400", "bg-cyan-400", "bg-emerald-400"];
        bar.style.width = s * 25 + "%";
        bar.className = "h-1 rounded transition-all " + colors[s];
      });
    }

    if (!g("f").dataset.matchBound) {
      g("f").dataset.matchBound = "1";
      g("f").addEventListener("submit", function (e) {
        if (a1.value !== a2.value) {
          e.preventDefault();
          if (g("err")) {
            g("err").classList.remove("hidden");
          }
        }
      });
    }
  }

  /* ----- 3. Verify OTP 6-Digit Box Controller Fallback ----- */
  if (!window.bx && g("boxes") && !g("boxes").dataset.bound) {
    g("boxes").dataset.bound = "1";
    var boxes = Array.prototype.slice.call(g("boxes").querySelectorAll("input"));
    boxes.forEach(function (b, i) {
      b.addEventListener("input", function () {
        b.value = b.value.replace(/\D/g, "");
        if (b.value && boxes[i + 1]) {
          boxes[i + 1].focus();
        }
      });
      b.addEventListener("keydown", function (e) {
        if (e.key === "Backspace" && !b.value && boxes[i - 1]) {
          boxes[i - 1].focus();
        }
      });
      b.addEventListener("paste", function (e) {
        var clip = e.clipboardData ? e.clipboardData.getData("text") : "";
        var t = (clip || "").replace(/\D/g, "").slice(0, 6);
        if (!t) {
          return;
        }
        e.preventDefault();
        t.split("").forEach(function (c, j) {
          if (boxes[j]) {
            boxes[j].value = c;
          }
        });
      });
    });

    if (g("f")) {
      g("f").addEventListener("submit", function () {
        if (g("otp")) {
          g("otp").value = boxes
            .map(function (b) {
              return b.value;
            })
            .join("");
        }
      });
    }
  }

  /* ----- 4. 500 Incident Reference Fallback ----- */
  if (g("trc") && !g("trc").textContent.trim()) {
    g("trc").textContent = "#MK-TRC-" + Date.now().toString().slice(-8);
  }

  /* ----- 5. Self-Service API Key Generator & Revoker ----- */
  window.generateApiKey = async function (opts) {
    var options = opts || {};
    var label =
      options.label ||
      (g("newKeyLabel") ? g("newKeyLabel").value.trim() : "") ||
      "Production Cluster Key";
    var company =
      options.company ||
      (g("newKeyCompany") ? g("newKeyCompany").value.trim() : "") ||
      "M&K-Cluster";
    var region =
      options.region ||
      (g("newKeyRegion") ? g("newKeyRegion").value : "") ||
      "ap-south-1";

    try {
      var res = await fetch("/api/keys/generate", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": csrf()
        },
        body: JSON.stringify({ label: label, company: company, region: region })
      });
      var data = await res.json();
      if (!res.ok) {
        alert(data.error || "Could not generate API key.");
        return null;
      }

      if (g("hk")) {
        g("hk").value = data.api_key;
      }
      if (g("generatedKeyOut")) {
        g("generatedKeyOut").classList.remove("hidden");
        g("generatedKeyOut").textContent = data.api_key;
      }
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(data.api_key).catch(function () {});
      }
      return data;
    } catch (err) {
      alert("Network error generating key: " + err.message);
      return null;
    }
  };

  window.revokeApiKey = async function (keyId, rowEl) {
    if (!keyId) {
      return;
    }
    try {
      var res = await fetch("/api/keys/revoke/" + encodeURIComponent(keyId), {
        method: "POST",
        headers: { "X-CSRFToken": csrf() }
      });
      if (res.ok && rowEl && rowEl.parentNode) {
        rowEl.parentNode.removeChild(rowEl);
      }
    } catch (err) {
      alert("Failed to revoke key: " + err.message);
    }
  };

  /* ----- 6. Dashboard Controller (Runs only if inline script did not bind) ----- */
  if (!g("logs") || typeof window.hubUpload === "function") {
    return;
  }

  var badge = function (s) {
    var score = parseFloat(s) || 0;
    var cls =
      score >= 0.8
        ? "bg-red-500/20 text-red-300 border border-red-500/30"
        : score >= 0.4
        ? "bg-amber-500/20 text-amber-300 border border-amber-500/30"
        : "bg-emerald-500/20 text-emerald-300 border border-emerald-500/30";
    return (
      '<span class="px-2 py-0.5 rounded-full text-xs font-mono ' +
      cls +
      '">' +
      score.toFixed(2) +
      "</span>"
    );
  };

  var stats = function () {
    var rows = Array.prototype.slice.call(document.querySelectorAll(".log-row"));
    if (g("sTotal")) {
      g("sTotal").textContent = rows.length;
    }
    if (g("sErr")) {
      g("sErr").textContent = rows.filter(function (x) {
        var lvl = (x.dataset.level || "").toUpperCase();
        return lvl === "ERROR" || lvl === "CRITICAL" || lvl === "SECURITY";
      }).length;
    }
    if (g("sWarn")) {
      g("sWarn").textContent = rows.filter(function (x) {
        return (x.dataset.level || "").toUpperCase() === "WARNING";
      }).length;
    }
  };

  var paint = function () {
    document.querySelectorAll(".log-row").forEach(function (r) {
      var lvl = (r.dataset.level || "INFO").toUpperCase();
      var lvlEl = r.querySelector(".lvl");
      if (lvlEl) {
        lvlEl.className = "lvl " + (COL[lvl] || "");
      }
      var thrEl = r.querySelector(".thr");
      if (thrEl) {
        thrEl.outerHTML = badge(r.dataset.score);
      }
      var msgEl = r.querySelector(".msg");
      if (msgEl && !msgEl.dataset.vaultFormatted) {
        msgEl.dataset.vaultFormatted = "1";
        msgEl.innerHTML = formatVaultMessage(msgEl.textContent);
      }
    });
    stats();
  };
  paint();

  window.openModal = function () {
    if (g("modal")) {
      g("modal").classList.remove("hidden");
    }
  };

  window.closeModal = function () {
    if (g("modal")) {
      g("modal").classList.add("hidden");
    }
  };

  if (g("flt")) {
    g("flt").onchange = function (e) {
      var target = e.target.value;
      document.querySelectorAll(".log-row").forEach(function (r) {
        r.style.display = !target || r.dataset.level === target ? "" : "none";
      });
    };
  }

  if (typeof window.io === "function") {
    var sock = window.io();
    var ws = function (t, c) {
      if (!g("ws")) {
        return;
      }
      g("ws").textContent = t;
      g("ws").className = "text-xs px-2 py-0.5 rounded-full " + c;
    };

    sock.on("connect", function () {
      ws("live", "bg-emerald-500/10 text-emerald-300");
    });
    sock.on("disconnect", function () {
      ws("offline", "bg-red-500/10 text-red-300");
    });

    sock.on("new_log", function (d) {
      var empty = g("empty");
      if (empty && empty.parentNode) {
        empty.parentNode.removeChild(empty);
      }
      var fallbackScore =
        d.level === "ERROR" || d.level === "CRITICAL" || d.level === "SECURITY" ? 0.95 : 0.1;
      var score =
        d.score !== undefined ? d.score : d.threat_score !== undefined ? d.threat_score : fallbackScore;

      var tr = document.createElement("tr");
      tr.className = "border-t border-white/5 log-row bg-cyan-400/10 transition-colors";
      tr.dataset.level = d.level || "INFO";
      tr.dataset.ts = d.timestamp || "";
      tr.dataset.tag = d.tag || "CORE";
      tr.dataset.score = score;

      tr.innerHTML =
        '<td class="py-2 pr-3 whitespace-nowrap text-slate-400 font-mono text-xs">' +
        esc(d.timestamp) +
        "</td>" +
        '<td><span class="lvl">' +
        esc(d.level) +
        "</span></td>" +
        '<td class="font-mono text-xs text-slate-300">' +
        esc(d.tag) +
        "</td>" +
        '<td class="msg max-w-md break-words" data-vault-formatted="1">' +
        formatVaultMessage(d.message) +
        "</td>" +
        '<td class="font-mono text-xs text-cyan-300">' +
        esc(d.trace_id) +
        "</td>" +
        '<td><span class="thr"></span></td>';

      g("logs").prepend(tr);
      paint();
      setTimeout(function () {
        tr.classList.remove("bg-cyan-400/10");
      }, 2000);
    });

    if (g("tf")) {
      g("tf").onsubmit = function (e) {
        e.preventDefault();
        var c = g("tc").value.trim();
        if (!c) {
          return;
        }
        sock.emit("terminal_command", { command: c });
        g("tc").value = "";
      };
    }

    sock.on("terminal_response", function (d) {
      var t = g("term");
      if (!t) {
        return;
      }
      var out = d.output || "";
      if (out.indexOf("CLEAR") !== -1) {
        t.textContent = "";
        return;
      }
      t.textContent += out;
      t.scrollTop = t.scrollHeight;
    });

    window.subscribe = function () {
      if (g("tele")) {
        g("tele").innerHTML = "";
      }
      sock.emit("subscribe_live_logs", {
        company: (g("clu") && g("clu").value) || "Default-Cluster"
      });
    };

    sock.on("live_response", function (d) {
      if (g("tele")) {
        g("tele").insertAdjacentHTML(
          "afterbegin",
          '<li class="text-emerald-300">' + esc(d.status) + "</li>"
        );
      }
    });

    sock.on("new_live_log", function (d) {
      if (!g("tele")) {
        return;
      }
      var line =
        d.log || "[" + (d.severity || "INFO") + "] [" + (d.tag || "MESH") + "] " + (d.message || "");
      var cluster = d.cluster || d.company || d.region || "M&K-Mesh";
      g("tele").insertAdjacentHTML(
        "afterbegin",
        '<li><span class="text-slate-500">' +
          esc(d.timestamp) +
          "</span> [" +
          esc(cluster) +
          "] " +
          formatVaultMessage(line) +
          "</li>"
      );
    });
  }

  window.exportCsv = async function () {
    var logs = Array.prototype.slice.call(document.querySelectorAll(".log-row")).map(function (r) {
      return {
        timestamp: r.dataset.ts,
        severity: r.dataset.level,
        tag: r.dataset.tag,
        message: r.querySelector(".msg").textContent,
        threat_score: r.dataset.score
      };
    });
    if (!logs.length) {
      return alert("No logs to export.");
    }

    var r = await fetch("/api/v3/reports/export-csv", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRFToken": csrf()
      },
      body: JSON.stringify({ logs: logs })
    });
    if (!r.ok) {
      return alert("Export failed (" + r.status + ")");
    }

    var disp = r.headers.get("Content-Disposition") || "";
    var match = disp.match(/filename=([^;]+)/i);
    var filename = match ? match[1].trim() : "mknexus_compliance_audit.csv";

    var blob = await r.blob();
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
  };

  window.hubUpload = async function () {
    var ep = g("hep").value;
    var pull = ep.slice(-5) === "/pull";
    var f = g("hf").files[0];
    var k = g("hk").value.trim();

    if (!k || (!pull && !f)) {
      return alert(pull ? "API key is required." : "API key and a .log/.txt/.json file are required.");
    }

    var fd = new FormData();
    if (!pull) {
      fd.append("file", f);
    }

    try {
      var r = await fetch(ep, {
        method: "POST",
        headers: { "X-API-Key": k },
        body: pull ? undefined : fd
      });
      var d = await r.json();
      if (!r.ok) {
        return alert(d.error || "Upload failed");
      }

      var sum = d.category_summary || d.summary || {};
      var data = d.categorized_data || d.detailed_logs || {};

      g("hubOut").classList.remove("hidden");
      g("hCl").textContent = d.cluster_hub || d.company || "Cluster";
      g("hTi").textContent = d.cluster_threat_index !== undefined ? d.cluster_threat_index : "0.00";
      g("hTot").textContent =
        d.total_logs_analyzed !== undefined
          ? d.total_logs_analyzed
          : d.total_logs_processed !== undefined
          ? d.total_logs_processed
          : 0;

      g("hSum").innerHTML = Object.keys(sum)
        .map(function (n) {
          return (
            '<div class="glass p-2"><div class="text-slate-400 uppercase text-[11px]">' +
            esc(n) +
            '</div><div class="text-lg text-white font-semibold">' +
            esc(sum[n]) +
            "</div></div>"
          );
        })
        .join("");

      var rowsHtml = [];
      Object.keys(data).forEach(function (c) {
        var arr = data[c] || [];
        arr.forEach(function (x) {
          var aiNote = x.team
            ? '<div class="text-[11px] text-cyan-300/80 mt-0.5">&rarr; ' +
              esc(x.team) +
              ": " +
              esc(x.reason || "") +
              (x.fix ? " &middot; fix: " + esc(x.fix) : "") +
              "</div>"
            : "";

          rowsHtml.push(
            '<tr class="border-t border-white/5">' +
              '<td class="py-1.5 ' +
              (COL[c] || "") +
              '">' +
              esc(c) +
              "</td>" +
              '<td class="break-all">' +
              formatVaultMessage(x.message) +
              aiNote +
              "</td>" +
              "<td>" +
              badge(x.threat_score) +
              "</td>" +
              '<td class="text-slate-400 font-mono text-xs">' +
              esc(x.timestamp) +
              "</td>" +
              "</tr>"
          );
        });
      });
      g("hRows").innerHTML = rowsHtml.join("");
    } catch (e) {
      alert("Network error: " + e.message);
    }
  };
})();