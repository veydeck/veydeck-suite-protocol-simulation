/** 转换为对象前保留表单行，防止重复名称在序列化时被覆盖。 */
export interface HeaderRow {
  name: string;
  value: string;
}

const reserved = new Set([
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "proxy-connection",
  "te",
  "trailer",
  "upgrade",
]);
const token = /^[!#$%&'*+.^_\x60|~A-Za-z0-9-]+$/;
const control = /\p{Cc}/u;
export const maxHeaderCount = 128;

/** 错误只包含字段位置与翻译键，不附带用户填写的值。 */
export class HttpFormError extends Error {
  constructor(
    message: string,
    readonly field: string,
  ) {
    super(message);
  }
}

/** 返回当前行的错误，大小写冲突只标记后出现的行。 */
export function headerProblem(rows: HeaderRow[], index: number) {
  const { name, value } = rows[index];
  if (!token.test(name) || name.length > 65535) return "invalidName";
  const key = name.toLowerCase();
  if (key === "server") return "server";
  if (reserved.has(key)) return "reserved";
  if (rows.slice(0, index).some((row) => row.name.toLowerCase() === key))
    return "duplicate";
  if (control.test(value)) return "invalidValue";
  return "";
}

/** 表单与 JSON 采用相同的逐行校验规则。 */
function checkRows(rows: HeaderRow[], field: string) {
  if (rows.length > maxHeaderCount) throw new HttpFormError("limit", field);
  rows.forEach((_, index) => {
    const issue = headerProblem(rows, index);
    if (issue) throw new HttpFormError(issue, field + " #" + (index + 1));
  });
}

/** 空集合省略，显式的空字符串值保留。 */
export function buildHeaders(rows: HeaderRow[], field: string) {
  checkRows(rows, field);
  return rows.length
    ? Object.fromEntries(rows.map((row) => [row.name, row.value]))
    : undefined;
}

/** 拒绝数组和非对象，避免错误解析为序号命名的响应头。 */
function object(value: unknown, field: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new HttpFormError("invalidObject", field);
  return value as Record<string, unknown>;
}

/** 读取后端的可选字符串映射。 */
function headerRows(value: unknown, field: string): HeaderRow[] {
  const rows = Object.entries(object(value ?? {}, field)).map(
    ([name, value]) => {
      if (typeof value !== "string")
        throw new HttpFormError("invalidValue", field);
      return { name, value };
    },
  );
  checkRows(rows, field);
  return rows;
}

/** 校验独立 Server 字段，与服务端的字节限制一致。 */
export function checkServer(value: unknown) {
  if (
    value != null &&
    (typeof value !== "string" ||
      !value ||
      control.test(value) ||
      new TextEncoder().encode(value).length > 255)
  )
    throw new HttpFormError("invalidServer", "server_header");
}

/** 解析两层响应头，直接提交高级 JSON 时保留原始配置。 */
export function readHttpConfig(raw: unknown) {
  const root = object(raw, "HTTP");
  const config = "behavior" in root ? object(root.behavior, "behavior") : root;
  checkServer(config.server_header);
  const headers = headerRows(config.headers, "headers");
  const paths = config.exploit_paths ?? [];
  if (!Array.isArray(paths))
    throw new HttpFormError("invalidList", "exploit_paths");
  const routes = paths.map((item: unknown, index) => {
    const field = "exploit_paths[" + index + "]";
    const route = object(item, field);
    return {
      route,
      field,
      responseHeaders: headerRows(
        route.response_headers,
        field + ".response_headers",
      ),
    };
  });
  return { root, config, headers, routes };
}

/** 仅在能完整表示 JSON 字段时才切回表单，失败时保留编辑中的原文。 */
export function toHttpForm(raw: unknown, methods: string[]) {
  const { root, config, headers, routes } = readHttpConfig(raw);
  if (root !== config) checkKeys(root, ["behavior"], "HTTP");
  checkKeys(
    config,
    ["server_header", "html", "credentials", "headers", "exploit_paths"],
    "HTTP",
  );
  // 引导表单把空 HTML 解释为默认页面，不能静默替换 JSON 中显式指定的空响应体。
  if (
    config.html === "" ||
    (config.html != null && typeof config.html !== "string")
  )
    throw new HttpFormError("unsupported", "html");
  const accounts = config.credentials ?? [];
  if (!Array.isArray(accounts))
    throw new HttpFormError("invalidList", "credentials");
  const credentials = accounts.map((value: unknown) => {
    const account = object(value, "credentials");
    checkKeys(account, ["username", "password", "display_name"], "credentials");
    const { username, password, display_name: displayName = "" } = account;
    if (
      typeof username !== "string" ||
      typeof password !== "string" ||
      typeof displayName !== "string" ||
      (!username && !password)
    )
      throw new HttpFormError("unsupported", "credentials");
    return { username, password, displayName };
  });
  const paths = routes.map(({ route, field, responseHeaders }) => {
    checkKeys(
      route,
      [
        "path",
        "trigger_method",
        "response_status",
        "response_body",
        "response_headers",
      ],
      field,
    );
    const {
      path,
      trigger_method: method,
      response_status: status,
      response_body: body,
    } = route;
    if (
      typeof path !== "string" ||
      typeof body !== "string" ||
      typeof status !== "number" ||
      !Number.isInteger(status) ||
      status <= 0 ||
      status > 65535 ||
      (method != null &&
        (typeof method !== "string" ||
          method === "ANY" ||
          !methods.includes(method)))
    ) {
      throw new HttpFormError("unsupported", field);
    }
    return {
      path,
      triggerMethod: method ?? "ANY",
      responseStatus: String(status),
      responseBody: body,
      responseHeaders,
    };
  });
  return {
    serverHeader: String(config.server_header ?? ""),
    html: config.html ?? "",
    headers,
    paths,
    credentials,
  };
}

/** 未知字段保留在高级模式，阻止静默丢弃。 */
function checkKeys(
  value: Record<string, unknown>,
  allowed: string[],
  field: string,
) {
  if (Object.keys(value).some((key) => !allowed.includes(key)))
    throw new HttpFormError("unsupported", field);
}
