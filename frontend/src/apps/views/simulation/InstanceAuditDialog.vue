<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import {
  VeyButton,
  VeyCheckbox,
  VeyDialog,
  VeyDescriptions,
  VeyLoading,
  VeyPagination,
  VeyTable,
  VeyTag,
  VeyTooltip,
} from "@/components/ui";
import type { VeyTableColumn } from "@veydeck/vue";
import {
  simulationApi,
  type SimInstance,
  type SimLog,
} from "@/api/modules/simulation";
import { useNotificationStore } from "@/stores/notification";
import { formatDateTime } from "@/utils/time";

const props = defineProps<{
  visible: boolean;
  instance: SimInstance | null;
}>();

const emit = defineEmits<{
  close: [];
}>();

const { t } = useI18n();
const pageSize = 50;
const records = ref<SimLog[]>([]);
const page = ref(1);
const total = ref(0);
const loading = ref(false);
const notificationStore = useNotificationStore();
const loaded = ref(false),
  failed = ref(false);
const autoRefresh = ref(false);
const selectedAuthentication = ref<Record<string, unknown> | null>(null);
const authenticationPanel = ref<HTMLElement | null>(null);
let authenticationTrigger: HTMLElement | null = null;

/** 只读取结构化认证事件，避免把任意元数据当作认证材料展示。 */
const authenticationOf = (row: SimLog): Record<string, unknown> | null => {
  if (row.eventType !== "auth_attempt") return null;
  const value = row.metadata?.authentication;
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
};

/** 在独立详情视图中查看认证，并记住返回列表时的焦点位置。 */
const viewAuthentication = (row: SimLog, event: MouseEvent) => {
  authenticationTrigger = event.currentTarget as HTMLElement;
  selectedAuthentication.value = authenticationOf(row);
  void nextTick(() =>
    authenticationPanel.value?.querySelector("button")?.focus(),
  );
};

/** 保留完整认证原文，供按需展开的取证视图使用。 */
const authenticationText = computed(() =>
  JSON.stringify(selectedAuthentication.value, null, 2),
);

/** 将未知字段安全转为可读文本，保留空字符串及原始对象内容。 */
const fieldText = (value: unknown): string => {
  if (value === null || value === undefined) return "—";
  return typeof value === "object"
    ? JSON.stringify(value, null, 2)
    : String(value);
};

/** 认证基本信息按固定语义排序，长标识不依赖 JSON 字段名辨识。 */
const authenticationItems = computed(() => {
  const auth = selectedAuthentication.value;
  if (!auth) return [];
  return [
    {
      label: t("app.simulation.auditDialog.identity"),
      value: fieldText(auth.identity),
    },
    {
      label: t("app.simulation.auditDialog.mechanism"),
      value: fieldText(auth.mechanism),
    },
    { label: t("app.simulation.auditDialog.outcome"), slot: "outcome" },
    {
      label: t("app.simulation.auditDialog.sessionId"),
      value: fieldText(auth.sessionId),
    },
    {
      label: t("app.simulation.auditDialog.attemptId"),
      value: fieldText(auth.attemptId),
    },
  ];
});

/** 原始密码严格按 UTF-8 解码，二进制或非法编码仅显示十六进制原文。 */
const decodePassword = (value: unknown): string | null => {
  if (typeof value !== "string" || !/^(?:[0-9a-f]{2})*$/i.test(value))
    return null;
  try {
    const bytes = Uint8Array.from(value.match(/../g) || [], (byte) =>
      parseInt(byte, 16),
    );
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      bytes,
    );
  } catch {
    return null;
  }
};

/** 直接展示实际捕获的材料，不把挑战响应或证明值伪装为明文密码。 */
const materialItems = computed(() => {
  const material = selectedAuthentication.value?.material;
  if (!material || typeof material !== "object" || Array.isArray(material))
    return [];
  const entries = Object.entries(material as Record<string, unknown>);
  const items = entries.map(([key, value]) => ({
    label: t(`app.simulation.auditDialog.materialFields.${key}`, key),
    value: fieldText(value),
    slot: "materialValue",
  }));
  const password = decodePassword(
    (material as Record<string, unknown>).password_hex,
  );
  if (password !== null) {
    items.unshift({
      label: t("app.simulation.auditDialog.password"),
      value:
        password === ""
          ? t("app.simulation.auditDialog.emptyPassword")
          : password,
      slot: "materialValue",
    });
  }
  return items;
});

/** 成功与失败保留清晰的文字和状态标签，未知结果按原文显示。 */
const authenticationOutcome = computed(() => {
  const outcome = selectedAuthentication.value?.outcome;
  return outcome === "accepted" || outcome === "rejected"
    ? t(`app.simulation.auditDialog.${outcome}`)
    : fieldText(outcome);
});

/** 返回保留分页和滚动位置的审计列表，并恢复概要入口焦点。 */
const closeAuthentication = () => {
  selectedAuthentication.value = null;
  const trigger = authenticationTrigger;
  authenticationTrigger = null;
  void nextTick(() => {
    if (props.visible && trigger?.isConnected) trigger.focus();
  });
};
let refreshTimer: ReturnType<typeof setInterval> | null = null;
let requestVersion = 0;

const title = computed(() =>
  t(
    selectedAuthentication.value
      ? "app.simulation.auditDialog.authenticationTitle"
      : "app.simulation.auditDialog.title",
    {
      name: props.instance?.ruleName || "-",
    },
  ),
);
const totalPages = computed(() =>
  Math.max(1, Math.ceil(total.value / pageSize)),
);
const columns = computed<VeyTableColumn[]>(() => [
  { label: t("common.index"), width: 70, align: "center", slot: "index" },
  {
    label: t("app.simulation.logs.columns.time"),
    width: 180,
    align: "center",
    slot: "time",
  },
  {
    prop: "clientIp",
    label: t("app.simulation.logs.columns.clientIp"),
    width: 140,
    align: "center",
  },
  {
    prop: "clientPort",
    label: t("app.simulation.logs.columns.clientPort"),
    width: 100,
    align: "center",
  },
  {
    label: t("app.simulation.logs.columns.eventType"),
    width: 140,
    align: "center",
    slot: "type",
  },
  {
    label: t("app.simulation.logs.columns.summary"),
    minWidth: 320,
    slot: "summary",
  },
]);

/** 根据诱捕事件类型返回对应状态标签。 */
const eventTypeTag = (type: string) => {
  if (type === "exploit_attempt" || type === "auth_attempt") return "danger";
  if (type === "http_request") return "info";
  if (
    type === "redis_command" ||
    type === "ftp_command" ||
    type === "rdp_negotiation" ||
    type === "smtp_command" ||
    type === "pop3_command" ||
    type === "imap_command"
  )
    return "warning";
  return "success";
};

/** 成功后才切换页码和数据，静默轮询期间保留表格与焦点。 */
async function loadAuditLogs(silent = false, requestedPage = page.value) {
  const instanceId = props.instance?.instanceId;
  if (!props.visible || !instanceId) return;
  const version = ++requestVersion;
  loading.value = true;
  let message = t("app.simulation.auditDialog.loadFailed");
  try {
    const response = await simulationApi.listInstanceAuditLogs(instanceId, {
      page: requestedPage,
      pageSize,
    });
    if (version !== requestVersion) return;
    if (!response.success || !response.data) {
      if (response.message === "simulation instance not found")
        message = t("app.simulation.auditDialog.instanceUnavailable");
      throw new Error();
    }
    records.value = response.data.records;
    total.value = response.data.total;
    page.value = requestedPage;
    loaded.value = true;
    failed.value = false;
  } catch {
    if (version !== requestVersion) return;
    if (!silent || !failed.value) notificationStore.error(message);
    failed.value = true;
  } finally {
    if (version === requestVersion) loading.value = false;
  }
}

const stopRefreshTimer = () => {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
};

const syncRefreshTimer = () => {
  stopRefreshTimer();
  if (props.visible && autoRefresh.value) {
    refreshTimer = setInterval(() => {
      if (!loading.value && !selectedAuthentication.value)
        void loadAuditLogs(true);
    }, 10_000);
  }
};

watch(
  () => [props.visible, props.instance?.instanceId] as const,
  ([visible]) => {
    requestVersion += 1;
    closeAuthentication();
    records.value = [];
    total.value = 0;
    loaded.value = false;
    failed.value = false;
    loading.value = false;
    stopRefreshTimer();
    if (!visible) return;
    page.value = 1;
    void loadAuditLogs();
    syncRefreshTimer();
  },
);

watch(autoRefresh, syncRefreshTimer);

onUnmounted(() => {
  requestVersion += 1;
  stopRefreshTimer();
});
</script>

<template>
  <VeyDialog
    :visible="visible"
    :title="title"
    width="min(1080px, 92vw)"
    @close="selectedAuthentication ? closeAuthentication() : emit('close')"
  >
    <div class="audit-dialog" data-ui="instance-audit-dialog">
      <div class="audit-context" data-slot="header">
        <span>
          <strong>{{ t("app.simulation.auditDialog.protocol") }}</strong>
          {{ instance?.protocol?.toUpperCase() || "-" }}
        </span>
        <span>
          <strong>{{ t("app.simulation.auditDialog.listenPort") }}</strong>
          {{
            instance?.endpoints
              .map(
                (endpoint) =>
                  endpoint.hostPort + "/" + endpoint.transport.toUpperCase(),
              )
              .join(", ") || "-"
          }}
        </span>
        <span class="audit-instance-id">
          <strong>{{ t("app.simulation.auditDialog.instanceId") }}</strong>
          {{ instance?.instanceId || "-" }}
        </span>
      </div>

      <div
        v-if="!selectedAuthentication"
        class="audit-toolbar"
        data-ui="instance-audit-toolbar"
      >
        <label class="auto-refresh-control">
          <VeyCheckbox
            :model-value="autoRefresh"
            @change="(value) => (autoRefresh = value)"
          />
          <span>{{ t("app.simulation.logs.autoRefresh") }}</span>
        </label>
        <VeyButton
          type="secondary"
          size="small"
          data-ui="refresh-audit"
          :disabled="loading"
          @click="loadAuditLogs()"
        >
          {{ t(failed ? "common.retry" : "app.simulation.logs.refresh") }}
        </VeyButton>
      </div>

      <div
        v-if="selectedAuthentication"
        ref="authenticationPanel"
        class="authentication-detail"
        data-ui="authentication-detail"
      >
        <div class="authentication-actions">
          <VeyButton
            type="secondary"
            size="small"
            data-ui="authentication-close"
            @click="closeAuthentication"
          >
            {{ t("app.simulation.auditDialog.backToAudit") }}
          </VeyButton>
        </div>
        <div class="authentication-content" data-ui="authentication-content">
          <VeyDescriptions
            :items="authenticationItems"
            :column="1"
            border
            data-ui="authentication-fields"
          >
            <template #outcome>
              <VeyTag
                :type="
                  selectedAuthentication.outcome === 'accepted'
                    ? 'success'
                    : selectedAuthentication.outcome === 'rejected'
                      ? 'danger'
                      : 'info'
                "
                size="small"
                >{{ authenticationOutcome }}</VeyTag
              >
            </template>
          </VeyDescriptions>
          <div
            class="authentication-material"
            data-ui="authentication-material"
          >
            <h3>{{ t("app.simulation.auditDialog.material") }}</h3>
            <VeyDescriptions
              v-if="materialItems.length"
              :items="materialItems"
              :column="1"
              border
            >
              <template #materialValue="{ item }">
                <pre>{{ item.value }}</pre>
              </template>
            </VeyDescriptions>
            <p v-else class="authentication-no-material">
              {{ t("app.simulation.auditDialog.noMaterial") }}
            </p>
          </div>
          <details class="authentication-raw" data-ui="authentication-raw">
            <summary>{{ t("app.simulation.auditDialog.rawData") }}</summary>
            <pre>{{ authenticationText }}</pre>
          </details>
        </div>
      </div>

      <div
        v-show="!selectedAuthentication"
        class="audit-table-region"
        data-slot="body"
        :aria-busy="loading"
      >
        <VeyTable
          :data="records"
          :columns="columns"
          border
          data-ui="instance-audit-table"
        >
          <template #index="{ index }">
            {{ (page - 1) * pageSize + index + 1 }}
          </template>
          <template #time="{ row }">
            <span class="audit-time">{{ formatDateTime(row.timestamp) }}</span>
          </template>
          <template #type="{ row }">
            <VeyTag :type="eventTypeTag(row.eventType)" size="small">
              {{ row.eventType.toUpperCase() }}
            </VeyTag>
          </template>
          <template #summary="{ row }">
            <button
              v-if="authenticationOf(row)"
              type="button"
              class="audit-summary-link"
              :aria-label="
                t('app.simulation.auditDialog.viewAuthentication', {
                  summary: row.detailSummary,
                })
              "
              data-ui="authentication-view"
              @click="viewAuthentication(row, $event)"
            >
              {{ row.detailSummary }}
            </button>
            <VeyTooltip v-else :text="row.detailSummary" position="top">
              <div class="audit-summary" data-ui="audit-summary">
                {{ row.detailSummary }}
              </div>
            </VeyTooltip>
          </template>
          <template #empty>
            <div class="audit-empty">
              <span v-if="loaded"> {{ t("app.simulation.logs.empty") }}</span>
              <VeyButton
                v-else-if="failed && !loading"
                data-ui="retry-audit"
                @click="loadAuditLogs()"
                >{{ t("common.retry") }}</VeyButton
              >
            </div>
          </template>
        </VeyTable>
        <VeyLoading
          :loading="loading && !loaded"
          cover
          data-ui="instance-audit-loading"
        />
      </div>

      <div
        v-if="!selectedAuthentication"
        class="audit-footer"
        data-slot="footer"
      >
        <span v-if="loaded">{{
          failed
            ? t("common.stale")
            : t("app.simulation.auditDialog.total", { total })
        }}</span>
        <VeyPagination
          v-if="loaded"
          :current-page="page"
          :total-pages="totalPages"
          @page-change="(value) => loadAuditLogs(false, value)"
        />
      </div>
    </div>
  </VeyDialog>
</template>

<style scoped>
.authentication-detail {
  display: flex;
  flex: 1;
  flex-direction: column;
  min-height: 0;
  overflow: hidden;
  background: var(--vdl-bg-card);
  color: var(--vdl-text-primary);
  border: 1px solid var(--vdl-border-default);
  border-radius: var(--vdl-radius-md);
}

.authentication-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--vdl-space-2);
  padding: var(--vdl-space-3);
  border-bottom: 1px solid var(--vdl-border-default);
  background: var(--vdl-bg-panel);
}

.authentication-content {
  min-height: 0;
  overflow: auto;
  padding: var(--vdl-space-4);
  scrollbar-gutter: stable;
}

.authentication-content :deep(.vl-descriptions-content) {
  min-width: 0;
  overflow-wrap: anywhere;
  font-family: var(--vdl-font-mono);
}

.authentication-content :deep(.vl-descriptions-label) {
  color: var(--vdl-text-secondary);
}

.authentication-material {
  margin-top: var(--vdl-space-4);
}

.authentication-material h3 {
  margin: 0 0 var(--vdl-space-3);
  font-size: 14px;
  font-weight: 600;
}

.authentication-no-material {
  color: var(--vdl-text-secondary);
}

.authentication-raw {
  margin-top: var(--vdl-space-4);
  padding-top: var(--vdl-space-3);
  border-top: 1px solid var(--vdl-border-default);
}

.authentication-raw summary {
  padding: var(--vdl-space-2) 0;
  color: var(--vdl-text-secondary);
  cursor: pointer;
}

.authentication-detail pre {
  margin: 0;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  font-family: var(--vdl-font-mono);
  font-size: 13px;
  line-height: 1.6;
  color: var(--vdl-text-primary);
}

.audit-dialog {
  display: flex;
  height: min(68vh, 640px);
  min-height: 0;
  flex-direction: column;
  gap: var(--vdl-space-3);
  padding: var(--vdl-space-3);
  background: var(--vdl-bg-panel);
  border-radius: var(--vdl-radius-md);
}

.audit-context,
.audit-toolbar,
.audit-footer {
  display: flex;
  align-items: center;
  gap: var(--vdl-space-4);
}

.audit-context {
  flex-wrap: wrap;
  padding: var(--vdl-space-3);
  border: 1px solid var(--vdl-border-subtle);
  border-radius: var(--vdl-radius-md);
  background: var(--vdl-bg-panel);
  color: var(--vdl-text-secondary);
  font-size: 13px;
}

.audit-context strong {
  margin-right: var(--vdl-space-1);
  color: var(--vdl-text-secondary);
  font-weight: 500;
}

.audit-instance-id,
.audit-time {
  font-family: var(--vdl-font-mono);
}

.audit-instance-id {
  min-width: 0;
  overflow-wrap: anywhere;
}

.audit-toolbar {
  justify-content: flex-end;
}

.auto-refresh-control {
  display: inline-flex;
  align-items: center;
  gap: var(--vdl-space-2);
  color: var(--vdl-text-secondary);
  font-size: 13px;
  cursor: pointer;
}

.audit-table-region {
  position: relative;
  display: flex;
  flex: 1;
  flex-direction: column;
  min-height: 0;
  overflow: hidden;
}

.audit-table-region :deep(.vl-table-container) {
  flex: 1;
  height: auto;
  min-height: 0;
}

.audit-empty {
  padding: var(--vdl-space-6) var(--vdl-space-4);
  text-align: center;
}

.audit-empty {
  color: var(--vdl-text-subtle);
}

.audit-time {
  color: var(--vdl-text-secondary);
  font-size: 12px;
}

.audit-summary {
  overflow: hidden;
  color: var(--vdl-text-primary);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.audit-dialog .audit-summary-link {
  display: inline;
  height: auto;
  max-width: 100%;
  padding: var(--vdl-space-1) 0;
  border: 0;
  border-radius: var(--vdl-radius-sm);
  background: transparent;
  box-shadow: none;
  color: var(--vdl-primary);
  font: inherit;
  line-height: 1.6;
  text-align: left;
  white-space: normal;
  overflow-wrap: anywhere;
  text-decoration: underline;
  text-decoration-thickness: 1px;
  text-underline-offset: 3px;
  cursor: pointer;
}

.audit-dialog .audit-summary-link:not(:disabled):hover {
  background: var(--vdl-bg-panel);
  color: var(--vdl-primary);
}

.audit-dialog .audit-summary-link:focus-visible,
.authentication-raw summary:focus-visible {
  outline: 2px solid var(--vdl-primary);
  outline-offset: 2px;
}

.audit-footer {
  justify-content: space-between;
  padding-top: var(--vdl-space-3);
  border-top: 1px solid var(--vdl-border-subtle);
  color: var(--vdl-text-muted);
  font-size: 12px;
}

@media (max-width: 640px) {
  .authentication-content {
    padding: var(--vdl-space-2);
  }

  .authentication-content :deep(.vl-descriptions-item) {
    flex-direction: column;
  }

  .authentication-content :deep(.vl-descriptions-label) {
    width: auto;
  }

  .audit-context,
  .audit-footer {
    align-items: flex-start;
    flex-direction: column;
  }
}
</style>
