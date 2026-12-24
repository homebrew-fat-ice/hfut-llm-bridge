package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/homebrew-fat-ice/hfut-llm-bridge/internal/codec"
	"github.com/homebrew-fat-ice/hfut-llm-bridge/internal/proxy"
	"github.com/homebrew-fat-ice/hfut-llm-bridge/internal/session"
)

type Controller struct {
	listenAddr  string
	mapping     *codec.TargetMapping
	sessions    *session.Manager
	proxyH      *proxy.Handler
	loginActive atomic.Bool
}

func NewController(listenAddr string, mapping *codec.TargetMapping, sessions *session.Manager, proxyH *proxy.Handler) *Controller {
	return &Controller{
		listenAddr: listenAddr,
		mapping:    mapping,
		sessions:   sessions,
		proxyH:     proxyH,
	}
}

func (c *Controller) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/", c.handleIndexOrProxy)
	mux.HandleFunc("/_bridge/status", c.handleStatus)
	mux.HandleFunc("/_bridge/ticket", c.handleSetTicket)
	mux.HandleFunc("/_bridge/verify", c.handleVerify)
	mux.HandleFunc("/_bridge/logout", c.handleLogout)
	mux.HandleFunc("/_bridge/browser-login", c.handleBrowserLogin)
}

func (c *Controller) handleIndexOrProxy(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" && r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Frame-Options", "DENY")
		_, _ = fmt.Fprint(w, strings.ReplaceAll(dashboardHTML, "__LISTEN_ADDR__", c.listenAddr))
		return
	}
	c.proxyH.ServeHTTP(w, r)
}

func (c *Controller) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	_, hasBrowserErr := session.FindLocalBrowser()
	writeJSON(w, http.StatusOK, map[string]any{
		"listen_addr":       c.listenAddr,
		"openai_base_url":   fmt.Sprintf("http://%s/v1", c.listenAddr),
		"target_intranet":   c.mapping.TargetOrigin + c.mapping.TargetBasePath,
		"webvpn_mapped_url": c.mapping.EncodedPrefix + c.mapping.TargetBasePath,
		"browser_available": hasBrowserErr == nil,
		"login_in_progress": c.loginActive.Load(),
		"session":           c.sessions.Snapshot(),
		"metrics":           c.proxyH.MetricsSnapshot(),
	})
}

func (c *Controller) handleSetTicket(w http.ResponseWriter, r *http.Request) {
	if !c.requireLocalMutationGuard(w, r) {
		return
	}
	var body struct {
		Ticket string `json:"ticket"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := c.sessions.SetAndVerify(ctx, body.Ticket); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session": c.sessions.Snapshot()})
}

func (c *Controller) handleVerify(w http.ResponseWriter, r *http.Request) {
	if !c.requireLocalMutationGuard(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	err := c.sessions.VerifyCurrent(ctx)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "session": c.sessions.Snapshot()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session": c.sessions.Snapshot()})
}

func (c *Controller) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !c.requireLocalMutationGuard(w, r) {
		return
	}
	c.sessions.Clear()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session": c.sessions.Snapshot()})
}

func (c *Controller) handleBrowserLogin(w http.ResponseWriter, r *http.Request) {
	if !c.requireLocalMutationGuard(w, r) {
		return
	}
	if !c.loginActive.CompareAndSwap(false, true) {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "登录窗口已在运行中，请在弹出的窗口完成登录"})
		return
	}
	defer c.loginActive.Store(false)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	if err := c.sessions.LoginViaLocalBrowser(ctx); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session": c.sessions.Snapshot()})
}

// requireLocalMutationGuard prevents drive-by CSRF attacks from external websites against 127.0.0.1.
func (c *Controller) requireLocalMutationGuard(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return false
	}
	if r.Header.Get("X-Bridge-Action") != "1" {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "missing local CSRF guard header"})
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		allowed1 := "http://" + c.listenAddr
		allowed2 := strings.Replace(allowed1, "127.0.0.1", "localhost", 1)
		if origin != allowed1 && origin != allowed2 {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin mutation denied"})
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

const dashboardHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HFUT LLM Bridge 本地控制台</title>
<style>
  :root { --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #f8fafc; --muted: #94a3b8; --ok: #10b981; --warn: #f59e0b; --err: #ef4444; --pri: #3b82f6; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; padding: 28px 16px; }
  .wrap { max-width: 780px; margin: 0 auto; }
  h1 { font-size: 22px; margin: 0 0 6px; display: flex; align-items: center; gap: 10px; }
  .sub { color: var(--muted); font-size: 13px; margin-bottom: 20px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-bottom: 16px; }
  .row { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }
  .badge { padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
  .b-active { background: rgba(16,185,129,.18); color: #34d399; }
  .b-empty { background: rgba(148,163,184,.18); color: #cbd5e1; }
  .b-expired { background: rgba(239,68,68,.18); color: #f87171; }
  .kv { display: grid; grid-template-columns: 140px 1fr; gap: 8px 12px; font-size: 13px; margin-top: 14px; }
  .kv div:nth-child(odd) { color: var(--muted); }
  code { background: #0b1120; padding: 2px 7px; border-radius: 5px; font-family: Consolas, monospace; font-size: 12.5px; color: #93c5fd; word-break: break-all; }
  .btns { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 14px; }
  button { background: var(--pri); color: #fff; border: none; border-radius: 7px; padding: 8px 15px; font-size: 13px; font-weight: 500; cursor: pointer; }
  button.sec { background: #334155; }
  button.danger { background: #7f1d1d; }
  button:disabled { opacity: .55; cursor: not-allowed; }
  input[type=text] { width: 100%; padding: 9px 12px; border-radius: 7px; border: 1px solid var(--border); background: #0b1120; color: var(--text); font-family: Consolas, monospace; font-size: 13px; margin-top: 8px; }
  .msg { font-size: 13px; margin-top: 10px; min-height: 20px; }
  .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-top: 12px; }
  .stat { background: #0b1120; border-radius: 8px; padding: 10px 12px; text-align: center; }
  .stat .n { font-size: 20px; font-weight: 700; color: #60a5fa; }
  .stat .l { font-size: 11.5px; color: var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <h1>HFUT LLM Bridge <span id="badge" class="badge b-empty">加载中</span></h1>
  <div class="sub">合工大校内大模型平台本地自托管桥接器 · 零第三方中转 · 自动修复 WebVPN SSE 截断</div>

  <div class="card">
    <div class="row"><strong>连接与客户端接入配置</strong></div>
    <div class="kv">
      <div>本地 OpenAI Base URL</div><div><code id="baseUrl">http://__LISTEN_ADDR__/v1</code></div>
      <div>客户端 API Key</div><div>填入你在校内平台申请的 <code>sk-...</code>（桥接器不存储你的密钥）</div>
      <div>校内目标地址</div><div><code id="targetUrl">-</code></div>
      <div>当前 WebVPN Ticket</div><div><code id="maskedTicket">未配置</code></div>
    </div>
    <div class="stats">
      <div class="stat"><div class="n" id="mTotal">0</div><div class="l">总转发请求</div></div>
      <div class="stat"><div class="n" id="mStream">0</div><div class="l">SSE 流式对话</div></div>
      <div class="stat"><div class="n" id="mRepaired">0</div><div class="l">已修复网关截断流</div></div>
      <div class="stat"><div class="n" id="mErr">0</div><div class="l">上游网络错误</div></div>
    </div>
  </div>

  <div class="card">
    <strong>方式一：本机浏览器独立窗口一键登录（推荐）</strong>
    <div style="font-size:12.5px;color:var(--muted);margin-top:4px;">拉起本机 Edge/Chrome 全新空白隔离窗口打开学校官方 WebVPN 登录页，完成认证后自动提取 Ticket 并关闭小窗，不触碰密码与日常浏览器数据。</div>
    <div class="btns">
      <button id="btnBrowser" onclick="browserLogin()">拉起独立窗口登录 WebVPN</button>
      <button class="sec" onclick="verifyNow()">立即检测会话有效性</button>
      <button class="danger" onclick="logoutNow()">清除本地 Ticket</button>
    </div>
  </div>

  <div class="card">
    <strong>方式二：手动粘贴 WebVPN Cookie（通用 / 远程无界面兜底）</strong>
    <div style="font-size:12.5px;color:var(--muted);margin-top:4px;">在浏览器登录 <a href="https://webvpn.hfut.edu.cn/login" target="_blank" style="color:#60a5fa;">webvpn.hfut.edu.cn</a> 后，按 F12 → Application → Cookies 复制 <code>wengine_vpn_ticketwebvpn_hfut_edu_cn</code> 的值（或整行 Cookie）粘贴到下方：</div>
    <input type="text" id="ticketInput" placeholder="例如：0123456789abcdef 或 wengine_vpn_ticketwebvpn_hfut_edu_cn=...">
    <div class="btns">
      <button onclick="saveTicket()">验证并保存 Ticket</button>
    </div>
    <div id="msg" class="msg"></div>
  </div>
</div>

<script>
function setMsg(text, ok) {
  const el = document.getElementById('msg');
  el.style.color = ok ? '#34d399' : '#f87171';
  el.textContent = text;
}
async function refreshStatus() {
  try {
    const r = await fetch('/_bridge/status');
    const d = await r.json();
    document.getElementById('baseUrl').textContent = d.openai_base_url;
    document.getElementById('targetUrl').textContent = d.target_intranet;
    document.getElementById('maskedTicket').textContent = d.session.masked_ticket || '未配置';
    document.getElementById('mTotal').textContent = d.metrics.total_requests;
    document.getElementById('mStream').textContent = d.metrics.stream_requests;
    document.getElementById('mRepaired').textContent = d.metrics.repaired_streams;
    document.getElementById('mErr').textContent = d.metrics.upstream_errors;

    const b = document.getElementById('badge');
    const st = d.session.state;
    b.className = 'badge ' + (st === 'active' ? 'b-active' : st === 'expired' ? 'b-expired' : 'b-empty');
    b.textContent = st === 'active' ? 'WebVPN 已就绪' : st === 'expired' ? '会话已过期' : '待配置 Ticket';
    document.getElementById('btnBrowser').disabled = !d.browser_available || d.login_in_progress;
  } catch (e) {}
}
async function postAct(url, body) {
  const r = await fetch(url, {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'X-Bridge-Action': '1'},
    body: JSON.stringify(body || {})
  });
  return await r.json();
}
async function saveTicket() {
  const v = document.getElementById('ticketInput').value.trim();
  if (!v) { setMsg('请先粘贴 Ticket 或 Cookie 字符串', false); return; }
  setMsg('正在向 webvpn.hfut.edu.cn 验证会话...', true);
  const d = await postAct('/_bridge/ticket', {ticket: v});
  if (d.ok) {
    document.getElementById('ticketInput').value = '';
    setMsg('验证通过，Ticket 已生效并加密权限落盘！', true);
  } else {
    setMsg('验证失败：' + d.error, false);
  }
  refreshStatus();
}
async function browserLogin() {
  setMsg('已拉起本机浏览器独立登录窗口，请在窗口中完成统一认证...', true);
  document.getElementById('btnBrowser').disabled = true;
  const d = await postAct('/_bridge/browser-login');
  if (d.ok) {
    setMsg('自动提取 Ticket 并验证成功！现在可以直接在 AI 客户端调用了。', true);
  } else {
    setMsg('弹窗登录未完成：' + d.error, false);
  }
  refreshStatus();
}
async function verifyNow() {
  setMsg('正在探测 WebVPN 会话状态...', true);
  const d = await postAct('/_bridge/verify');
  setMsg(d.ok ? '会话有效，校内隧道畅通！' : ('会话异常：' + d.error), d.ok);
  refreshStatus();
}
async function logoutNow() {
  await postAct('/_bridge/logout');
  setMsg('已清除本地缓存的 WebVPN Ticket。', true);
  refreshStatus();
}
refreshStatus();
setInterval(refreshStatus, 4000);
</script>
</body>
</html>`
