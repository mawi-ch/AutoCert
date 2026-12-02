import { useState, useEffect } from "react";
import { apiRequest, type SchedulerStatusItem } from "../../api";
import { useApp } from "../../app/AppContext";

export function useSystemState() {
  const { sysSettings } = useApp();
  const [initialCRLBaseURL, setInitialCRLBaseURL] = useState("");
  const [schedStatus, setSchedStatus] = useState<SchedulerStatusItem | null>(null);
  // Beim Öffnen den aktuellen Scheduler-Status laden.
  useEffect(() => {
    apiRequest<SchedulerStatusItem>("/api/v1/system/scheduler/status")
      .then(setSchedStatus)
      .catch(() => undefined);
  }, []);
  // Referenzwert für den Hinweis "CRL-Basis-URL geändert": der beim Öffnen gespeicherte Wert.
  useEffect(() => {
    if (sysSettings && initialCRLBaseURL === "") setInitialCRLBaseURL(sysSettings.public_crl_base_url || "");
  }, [sysSettings, initialCRLBaseURL]);
  return { initialCRLBaseURL, setInitialCRLBaseURL, schedStatus, setSchedStatus };
}

export type SystemState = ReturnType<typeof useSystemState>;
