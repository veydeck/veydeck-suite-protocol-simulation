<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { VeyButton, VeyTable, VeyTag } from "@/components/ui";
import CredsRuleDetail from "./CredsRuleDetail.vue";
import { resolveHttpPreviewHtml } from "../http-preview";

const props = defineProps<{
  config: Record<string, unknown> | null;
}>();

const emit = defineEmits<{
  preview: [html: string];
}>();

const { t } = useI18n();

/** 详情按原始拼写展示配置，只渲染纯文本。 */
function entries(value: unknown) {
  return Object.entries((value ?? {}) as Record<string, string>);
}

const globalHeaders = computed(() => entries(props.config?.headers));
const exploitPaths = computed(() => {
  const paths =
    (props.config?.exploit_paths as Array<{
      path: string;
      trigger_method?: string;
      response_status: number;
      response_headers?: Record<string, string>;
    }>) ?? [];
  return paths.map((route) => ({
    ...route,
    headers: entries(route.response_headers),
  }));
});
const showHeaders = computed(
  () =>
    globalHeaders.value.length > 0 ||
    exploitPaths.value.some((route) => route.headers.length),
);
const html = computed(() => resolveHttpPreviewHtml(props.config?.html));

/** 打开当前 HTTP 仿真首屏的套件内安全预览。 */
const handlePreview = () => {
  emit("preview", html.value);
};
</script>

<template>
  <CredsRuleDetail
    v-if="config?.credentials"
    protocol="http"
    :config="config"
    data-ui="http-credentials-detail"
  />
  <div
    v-if="globalHeaders.length"
    class="section-card"
    data-ui="http-global-detail"
  >
    <h4>{{ t("app.simulation.rules.headers.global") }}</h4>
    <div
      v-for="[name, value] in globalHeaders"
      :key="name"
      class="header-field"
    >
      <strong>{{ name }}</strong
      >: {{ value || '""' }}
    </div>
  </div>
  <div class="section-card">
    <h4>{{ t("app.simulation.rules.exploitPaths.interceptRoutes") }}</h4>
    <div class="table-scroll-container">
      <VeyTable
        :data="exploitPaths"
        :columns="[
          {
            label: t('common.index'),
            width: 70,
            align: 'center',
            slot: 'index',
          },
          {
            prop: 'path',
            label: t('app.simulation.rules.exploitPaths.path'),
            minWidth: 180,
          },
          {
            prop: 'trigger_method',
            label: t('app.simulation.rules.exploitPaths.method'),
            width: 100,
            align: 'center',
            slot: 'method',
          },
          {
            prop: 'response_status',
            label: t('app.simulation.rules.exploitPaths.status'),
            width: 100,
            align: 'center',
          },
          ...(showHeaders
            ? [
                {
                  label: t('app.simulation.rules.headers.route'),
                  minWidth: 190,
                  slot: 'headers',
                },
              ]
            : []),
        ]"
        border
      >
        <template #index="{ index }">
          {{ index + 1 }}
        </template>
        <template #method="{ row }">
          <VeyTag type="warning" size="small">{{
            row.trigger_method || "ANY"
          }}</VeyTag>
        </template>
        <template #headers="{ row }">
          <div data-ui="http-route-detail">
            <div
              v-for="[name, value] in row.headers"
              :key="name"
              class="header-field"
            >
              <strong>{{ name }}</strong
              >: {{ value || '""' }}
            </div>
            <span v-if="!row.headers.length">{{
              globalHeaders.length
                ? t("app.simulation.rules.headers.inherited")
                : "—"
            }}</span>
          </div>
        </template>
        <template #empty>
          <div class="empty-placeholder">
            {{ t("app.simulation.rules.exploitPaths.noRoutes") }}
          </div>
        </template>
      </VeyTable>
    </div>
    <p v-if="globalHeaders.length && exploitPaths.length" class="header-hint">
      {{ t("app.simulation.rules.headers.routeHint") }}
    </p>
  </div>

  <div class="section-card">
    <div class="section-header-row flex-layout flex-between flex-align-center">
      <h4>{{ t("app.simulation.rules.mockResponseHtml") }}</h4>
      <VeyButton
        type="primary"
        size="small"
        class="preview-launch-btn"
        data-ui="simulation-html-preview-open"
        :title="t('app.simulation.rules.preview.open')"
        @click="handlePreview"
      >
        {{ t("app.simulation.rules.preview.open") }}
      </VeyButton>
    </div>

    <div class="code-preview-container">
      <pre class="code-preview"><code>{{ html }}</code></pre>
    </div>
  </div>
</template>

<style scoped>
.flex-layout {
  display: flex;
}

.flex-between {
  justify-content: space-between;
}

.flex-align-center {
  align-items: center;
}

.section-card h4 {
  margin: 0 0 12px;
  font-size: 14px;
  color: var(--vdl-primary);
  font-weight: 600;
}

.table-scroll-container {
  max-height: 220px;
  overflow-y: auto;
  border-radius: var(--vdl-radius-md);
  border: 1px solid var(--vdl-border-subtle);
}

.empty-placeholder {
  text-align: center;
  padding: 32px 16px;
  color: var(--vdl-text-subtle);
  font-size: 13px;
}

.section-header-row {
  margin-bottom: 14px;
}

.section-header-row h4 {
  margin: 0 !important;
}

.preview-launch-btn {
  height: 24px;
  line-height: 1;
  padding: 0 var(--vdl-space-2);
  font-size: 11px;
}

.code-preview-container {
  max-height: 180px;
  overflow: auto;
  border-radius: var(--vdl-radius-md);
  border: 1px solid var(--vdl-border-subtle);
  background-color: var(--vdl-bg-input);
}

.code-preview {
  margin: 0;
  padding: var(--vdl-space-3);
  font-family: var(--vdl-font-mono);
  font-size: var(--vdl-font-body-sm);
  color: var(--vdl-text-secondary);
  white-space: pre-wrap;
  word-break: break-all;
}
.header-field {
  font-size: 13px;
  line-height: 1.6;
  font-family: var(--vdl-font-mono);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.header-hint {
  font-size: 12px;
  margin: var(--vdl-space-2) 0 0;
  color: var(--vdl-text-secondary);
}
</style>
