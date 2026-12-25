import { computed, onUnmounted, ref, watch, type Ref } from "vue";
import { useI18n } from "vue-i18n";
import { suiteBridge } from "@/suite-bridge";
import type { SimInstance } from "@/api/modules/simulation";

type Availability = {
  status: "missing" | "disabled" | "unavailable" | "ready";
  artifacts: string[];
};

/** 独立运行或未安装流量解析时只保留下载、删除操作。 */
export function useCaptureAnalysis(instances: Ref<SimInstance[]>) {
  const { t } = useI18n();
  const state = ref<Availability>({ status: "missing", artifacts: [] });
  const progress = ref<Record<string, number>>({});
  const ids = computed(() =>
    instances.value
      .flatMap((row) =>
        row.pcapStatus === "ready" && row.pcapArtifactId
          ? [row.pcapArtifactId]
          : [],
      )
      .sort(),
  );
  /** 手动刷新时也查询未变更成品，及时发现解析副本被删除或服务已恢复。 */
  function refresh() {
    if (window.parent !== window)
      suiteBridge.postMessage("suite:captures:lookup", {
        artifacts: ids.value,
      });
  }
  if (window.parent !== window) {
    const unsubscribe = suiteBridge.onMessage<Availability>(
      "host:captures:state",
      ({ payload }, event) => {
        if (
          event.source === window.parent &&
          event.origin === location.origin &&
          payload &&
          Array.isArray(payload.artifacts)
        )
          state.value = payload;
      },
    );
    const stopProgress = suiteBridge.onMessage<Record<string, number>>(
      "host:captures:progress",
      ({ payload }, event) => {
        if (
          event.source === window.parent &&
          event.origin === location.origin &&
          payload
        )
          progress.value = payload;
      },
    );
    // 实例轮询时仅在成品集合真正变化后刷新关联状态。
    watch(() => ids.value.join(","), refresh, { immediate: true });
    window.addEventListener("focus", refresh);
    onUnmounted(() => {
      unsubscribe();
      stopProgress();
      window.removeEventListener("focus", refresh);
    });
  }
  /** 打开请求交给桌面任务中心处理，套件不会获取目标入口或文件路径。 */
  function open(id: string) {
    if (state.value.status !== "ready" || id in progress.value) return;
    progress.value[id] = 0;
    suiteBridge.postMessage("suite:captures:open", { artifactId: id });
  }
  /** 同一成品在排队和传输期间锁定删除，已导入的成品直接查看。 */
  function action(row: SimInstance) {
    const id = row.pcapArtifactId ?? "";
    const busy = id in progress.value;
    const status = state.value.status;
    const label = busy
      ? "importing"
      : state.value.artifacts.includes(id)
        ? "viewAnalysis"
        : "analyze";
    return {
      visible: !!id && status !== "missing",
      busy,
      disabled: busy || status !== "ready",
      label: t("app.simulation.forensic." + label, {
        progress: progress.value[id] ?? 0,
      }),
      title:
        status === "disabled" || status === "unavailable"
          ? t("app.simulation.forensic." + status)
          : undefined,
      open: () => open(id),
    };
  }
  return { action, refresh };
}
