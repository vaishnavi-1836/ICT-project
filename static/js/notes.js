const KEY = "satd_jwt_token";
const TOKEN = () => localStorage.getItem(KEY);
const $ = (id) => document.getElementById(id);
const leave = () => { localStorage.removeItem(KEY); location.href = "/login"; };

async function call(url, method = "GET", body) {
  const res = await fetch(url, { method, body: body && JSON.stringify(body),
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${TOKEN()}` } });
  const data = await res.json();
  if (res.status === 401) leave();
  $("msg").textContent = res.ok ? "" : data.error || "Request failed.";
  return res.ok ? data : null;
}

function button(label, action) {
  const b = document.createElement("button");
  b.textContent = label;
  b.onclick = action;
  return b;
}

async function load() {
  const data = await call("/api/notes");
  if (!data) return;
  $("list").replaceChildren(...data.notes.map((n) => {
    const li = document.createElement("li");
    const p = document.createElement("p");
    p.textContent = n.body;
    li.append(p,
      button("Edit", async () => {
        if ($("text").value.trim()) {
          if (await call(`/api/notes/${n.id}`, "PUT", { body: $("text").value })) { $("text").value = ""; load(); }
        } else { $("text").value = n.body; $("msg").textContent = "Change the text, then press Edit on the same note."; }
      }),
      button("Delete", async () => { if (await call(`/api/notes/${n.id}`, "DELETE")) load(); }));
    return li;
  }));
}

$("add").onclick = async () => {
  if (await call("/api/notes", "POST", { body: $("text").value })) { $("text").value = ""; load(); }
};
$("out").onclick = async () => { await call("/api/auth/logout", "POST"); leave(); };
if (KEY) load(); else location.href = "/login";
