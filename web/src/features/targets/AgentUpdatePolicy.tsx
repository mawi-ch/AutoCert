import React, { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { apiRequest, type AgentUpdateSettings } from "../../api";
import { useI18n } from "../../i18n";
import { useCan } from "../../lib/permissions";
import { Field } from "../../components/Field";
import { Button } from "../../components/ui/Button";
import { Section } from "../../components/ui/Section";
import { fieldInput } from "../../components/ui/Steps";

/** When the agents of the selected tenant are updated: by hand or automatically in a maintenance window. */
export function AgentUpdatePolicy({
  settings,
  onSaved,
  busy,
  setBusy,
  pushToast,
}: {
  settings: AgentUpdateSettings;
  onSaved: (s: AgentUpdateSettings) => void;
  busy: boolean;
  setBusy: (b: boolean) => void;
  pushToast: (kind: "ok" | "err", msg: string) => void;
}) {
  const { t } = useI18n();
  const can = useCan();
  const editable = can("manage_pki");
  const [policy, setPolicy] = useState(settings.policy);
  const [start, setStart] = useState(settings.window_start || "02:00");
  const [hours, setHours] = useState(settings.window_hours || 2);
  useEffect(() => {
    setPolicy(settings.policy);
    setStart(settings.window_start || "02:00");
    setHours(settings.window_hours || 2);
  }, [settings]);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const next = await apiRequest<AgentUpdateSettings>("/api/v1/agent-updates", {
        method: "PUT",
        body: { policy, window_start: start, window_hours: hours },
      });
      onSaved(next);
      pushToast("ok", t("targets.agentUpdatesSaved"));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section
      title={
        <>
          <RefreshCw className="w-4 h-4 text-accent-ink" aria-hidden="true" /> {t("targets.agentUpdatesTitle")}
        </>
      }
      hint={t("targets.agentUpdatesHint", { version: settings.server_version, time: settings.server_time })}
    >
      <form onSubmit={save} className="space-y-3">
        <div className="grid gap-3 md:grid-cols-3">
          <Field label={t("targets.agentUpdatesPolicy")}>
            <select
              value={policy}
              disabled={!editable}
              onChange={(e) => setPolicy(e.target.value === "window" ? "window" : "manual")}
              className={fieldInput}
            >
              <option value="manual">{t("targets.agentUpdatesManual")}</option>
              <option value="window">{t("targets.agentUpdatesWindow")}</option>
            </select>
          </Field>
          {policy === "window" && (
            <>
              <Field label={t("targets.agentUpdatesStart")}>
                <input
                  type="time"
                  required
                  value={start}
                  disabled={!editable}
                  onChange={(e) => setStart(e.target.value)}
                  className={fieldInput}
                />
              </Field>
              <Field label={t("targets.agentUpdatesHours")}>
                <input
                  type="number"
                  min={1}
                  max={12}
                  required
                  value={hours}
                  disabled={!editable}
                  onChange={(e) => setHours(Number(e.target.value))}
                  className={fieldInput}
                />
              </Field>
            </>
          )}
        </div>
        {!settings.release_ready && (
          <p className="text-xs text-ink-muted break-words">{t("targets.agentUpdatesNoRelease")}</p>
        )}
        {editable && (
          <div className="flex justify-end">
            <Button variant="primary" size="sm" type="submit" disabled={busy}>
              {t("targets.agentUpdatesSave")}
            </Button>
          </div>
        )}
      </form>
    </Section>
  );
}
