import { ref } from "vue";
import type { ToastItem } from "@veydeck/vue";
import { useI18n } from "vue-i18n";
import { notifyHost } from "@/suite-bridge";

type NotifyType = "success" | "error" | "warning" | "info";

const NOTIFICATION_DURATION: Record<NotifyType, number> = {
  success: 6_000,
  info: 6_000,
  warning: 10_000,
  error: 10_000,
};

export const localToasts = ref<ToastItem[]>([]);
const timers = new Map<string, number>();
let nextId = 0;

/** 主控未接收通知时才在套件窗口展示，避免两处重复提示。 */
function emit(
  type: NotifyType,
  title: string,
  message: string,
  duration: number,
) {
  if (notifyHost({ type, title, message, duration })) return;
  const id = String(++nextId);
  localToasts.value.push({ id, type, title, message });
  timers.set(
    id,
    window.setTimeout(() => closeToast(id), duration),
  );
}

/** 同步清理自动关闭计时器与可见通知。 */
export function closeToast(id: string) {
  window.clearTimeout(timers.get(id));
  timers.delete(id);
  localToasts.value = localToasts.value.filter((item) => item.id !== id);
}

/** 窗口卸载时释放所有未到期的通知。 */
export function clearToasts() {
  for (const id of timers.keys()) closeToast(id);
}

/** 提供协议仿真套件统一的本地化通知入口。 */
export function useNotificationStore() {
  const { t } = useI18n();
  const notify = (type: NotifyType, message: string, duration?: number) =>
    emit(
      type,
      t(`notification.title.${type}`),
      message,
      duration ?? NOTIFICATION_DURATION[type],
    );

  return {
    success: (message: string, duration?: number) =>
      notify("success", message, duration),
    error: (message: string, duration?: number) =>
      notify("error", message, duration),
    warning: (message: string, duration?: number) =>
      notify("warning", message, duration),
    info: (message: string, duration?: number) =>
      notify("info", message, duration),
  };
}
