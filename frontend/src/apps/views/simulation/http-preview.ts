/**
 * @file http-preview.ts
 * @description HTTP 仿真规则首屏预览的默认内容与解析逻辑。
 */

/** 未配置自定义页面时使用的基础服务登录页。 */
export const DEFAULT_HTTP_PREVIEW_HTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Service Administration</title>
<style>body{margin:0;background:#f3f4f6;color:#1f2937;font:14px system-ui,sans-serif;display:grid;min-height:100vh;place-items:center}main{width:min(320px,85vw);padding:28px;background:white;border:1px solid #d1d5db;border-radius:6px}h1{font-size:20px;margin-top:0}label{display:block;margin-top:16px}input{box-sizing:border-box;width:100%;padding:9px;margin-top:6px;border:1px solid #9ca3af;border-radius:4px}button{width:100%;margin-top:20px;padding:10px;background:#334155;color:white;border:0;border-radius:4px}small{display:block;margin-top:20px;color:#64748b}</style></head>
<body><main data-page="service-login"><h1>Service Administration</h1><p>Sign in to manage internal services.</p>
<form action="/login" method="post"><label for="username">Username</label><input id="username" name="username" autocomplete="username" required maxlength="1024">
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="4096">
<button type="submit">Sign in</button></form><small>Internal services management</small></main></body></html>`;

/**
 * 解析 HTTP 规则的首屏 HTML，空值回退到基础服务登录页。
 * @param value 规则配置中的 HTML 字段。
 * @returns 可直接交给受限 iframe 渲染的 HTML。
 */
export function resolveHttpPreviewHtml(value: unknown): string {
  return typeof value === "string" && value.trim()
    ? value
    : DEFAULT_HTTP_PREVIEW_HTML;
}
