import { Award, Bot, Globe, Plus, Server, Upload } from "lucide-react";
import { useApp } from "../app/AppContext";
import { useI18n } from "../i18n";
import { ActionMenu, type ActionMenuItem } from "./ui/ActionMenu";

/** The ways to a certificate: internal and public run through the guided flow, import opens its panel. */
function useCertificateItems(onImport: () => void): ActionMenuItem[] {
  const { t } = useI18n();
  const { navigate } = useApp();
  return [
    { icon: <Award />, label: t("vault.newInternal"), hint: t("vault.newInternalHint"), onSelect: () => navigate("vault", "new/internal") },
    { icon: <Globe />, label: t("vault.newPublic"), hint: t("vault.newPublicHint"), onSelect: () => navigate("vault", "new/public") },
    { icon: <Upload />, label: t("vault.importExistingCertificatePfx"), hint: t("vault.newImportHint"), onSelect: onImport },
  ];
}

/** One entry point for all ways to a certificate. */
export function NewCertificateMenu({ onImport }: { onImport: () => void }) {
  const { t } = useI18n();
  return <ActionMenu label={t("vault.newCertificate")} icon={<Plus className="w-4 h-4" aria-hidden="true" />} items={useCertificateItems(onImport)} />;
}

/** Everything "New" offers; the top bar menu and the quick search (Ctrl+K) share it. */
export function useNewItems(): ActionMenuItem[] {
  const { t } = useI18n();
  const { navigate } = useApp();
  return [
    ...useCertificateItems(() => navigate("vault", "import")),
    { icon: <Server />, label: t("app.newSystem"), hint: t("app.newSystemHint"), onSelect: () => navigate("targets", "targets/new") },
    { icon: <Bot />, label: t("app.newAgent"), hint: t("app.newAgentHint"), onSelect: () => navigate("targets", "agents/new") },
  ];
}

/** Global "New" in the top bar: certificates, systems and agents from every page. */
export function NewMenu() {
  const { t } = useI18n();
  const items = useNewItems();
  // Secondary: the main action of the current page keeps the single accent.
  return <ActionMenu label={t("app.newMenu")} icon={<Plus className="w-4 h-4" aria-hidden="true" />} items={items} variant="secondary" />;
}
