import { useState, useEffect } from "react";
import { apiRequest, type SchedulerStatusItem } from "../../api";
import { useApp } from "../../app/AppContext";

export function useSystemState() {
  const { sysSettings } = useApp();
  const [initialCRLBaseURL, setInitialCRLBaseURL] = useState("");
  const [schedStatus, setSchedStatus] = useState<SchedulerStatusItem | null>(null);
  // Load the current scheduler status when opening.
  useEffect(() => {
    apiRequest<SchedulerStatusItem>("/api/v1/system/scheduler/status")
      .then(setSchedStatus)
      .catch(() => undefined);
  }, []);
  // Reference value for the "CRL base URL changed" notice: the value saved when opening.
  useEffect(() => {
    if (sysSettings && initialCRLBaseURL === "") setInitialCRLBaseURL(sysSettings.public_crl_base_url || "");
  }, [sysSettings, initialCRLBaseURL]);
  return { initialCRLBaseURL, setInitialCRLBaseURL, schedStatus, setSchedStatus };
}

export type SystemState = ReturnType<typeof useSystemState>;
