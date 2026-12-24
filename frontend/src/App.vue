<script setup lang="ts">
import { onUnmounted, watchEffect } from "vue";
import { useI18n } from "vue-i18n";
import { VeyLocaleProvider, VeyToast } from "@veydeck/vue";
import { localToasts, closeToast, clearToasts } from "./stores/notification";
import SimulationView from "./apps/views/SimulationView.vue";

const { locale, t } = useI18n();
watchEffect(() => {
  document.title = "Veydeck " + t("app.simulation.appName");
});
onUnmounted(clearToasts);
</script>

<template>
  <VeyLocaleProvider :locale="locale === 'en' ? 'en-US' : 'zh-CN'">
    <SimulationView />
    <VeyToast
      :toasts="localToasts"
      :close-label="t('common.close')"
      @close="closeToast"
    />
  </VeyLocaleProvider>
</template>
