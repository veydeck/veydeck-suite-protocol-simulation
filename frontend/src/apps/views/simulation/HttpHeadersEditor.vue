<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { VeyButton, VeyInput } from "@/components/ui";
import { headerProblem, maxHeaderCount, type HeaderRow } from "./http-headers";

const props = defineProps<{ scope: "global" | "route" }>();
const rows = defineModel<HeaderRow[]>({ required: true });
const { t } = useI18n();
const messages = computed(() =>
  rows.value.map((_, index) => headerProblem(rows.value, index)),
);

/** 新增一行，允许响应头值为空。 */
function addRow() {
  rows.value.push({ name: "", value: "" });
}
</script>

<template>
  <section class="headers-editor" :data-ui="'http-headers-' + props.scope">
    <div class="headers-title">
      <h4>{{ t("app.simulation.rules.headers." + scope) }}</h4>
      <VeyButton
        type="secondary"
        size="small"
        data-ui="add-header"
        :disabled="rows.length >= maxHeaderCount"
        @click="addRow"
      >
        {{ t("app.simulation.rules.headers.add") }}
      </VeyButton>
    </div>
    <p class="hint">
      {{ t("app.simulation.rules.headers." + scope + "Hint") }}
    </p>
    <div
      v-for="(row, index) in rows"
      :key="index"
      class="header-row"
      data-ui="header-row"
    >
      <VeyInput
        v-model="row.name"
        data-ui="header-name"
        :placeholder="t('app.simulation.rules.headers.name')"
        :aria-label="t('app.simulation.rules.headers.name')"
        :aria-invalid="!!messages[index] && messages[index] !== 'invalidValue'"
      />
      <VeyInput
        v-model="row.value"
        data-ui="header-value"
        :placeholder="t('app.simulation.rules.headers.value')"
        :aria-label="t('app.simulation.rules.headers.value')"
        :aria-invalid="messages[index] === 'invalidValue'"
      />
      <VeyButton
        type="danger"
        size="small"
        data-ui="remove-header"
        @click="rows.splice(index, 1)"
        >{{ t("common.delete") }}</VeyButton
      >
      <p v-if="messages[index]" data-ui="header-error" class="error">
        {{ t("app.simulation.rules.headers." + messages[index]) }}
      </p>
    </div>
  </section>
</template>

<style scoped>
.headers-editor {
  display: grid;
  gap: var(--vdl-space-2);
  container-type: inline-size;
}
.headers-title,
.header-row {
  gap: var(--vdl-space-2);
  align-items: center;
  justify-content: space-between;
}
.headers-title {
  display: flex;
  flex-wrap: wrap;
}
h4 {
  font-size: 14px;
  font-weight: 600;
  color: var(--vdl-primary);
}
[data-ui="http-headers-route"] {
  margin-bottom: var(--vdl-space-3);
}
[data-ui="http-headers-route"] h4 {
  font-size: 13px;
  color: var(--vdl-text-primary);
}
h4,
p {
  margin: 0;
}
.hint,
.error {
  font-size: 12px;
  color: var(--vdl-text-secondary);
}
.header-row {
  display: grid;
  grid-template-columns: minmax(0, 2fr) minmax(0, 3fr) auto;
}
.error {
  grid-column: 1/-1;
  color: var(--vdl-danger);
}
@container (max-width: 440px) {
  .header-row {
    grid-template-columns: minmax(0, 1fr) auto;
  }
  .header-row > :first-child {
    grid-column: 1/-1;
  }
}
</style>
