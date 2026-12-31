import { Link, useParams } from "react-router-dom";
import { PageTitle, PLANNED } from "../components/Shell";
import { Empty, Notice } from "../components/ui";
import { useI18n } from "../lib/i18n";

export function Planned() {
  const { key } = useParams();
  const { t } = useI18n();
  if (!PLANNED.some((p) => p.key === key)) return <Empty title={t("error.notFound")} />;
  return (
    <div className="max-w-2xl">
      <PageTitle title={t(`module.${key}`)}><span className="rounded-control border border-line px-2.5 py-1 text-dim">{t("module.planned")}</span></PageTitle>
      <p className="mb-4">{t(`module.${key}.desc`)}</p>
      <Notice>{t("module.plannedBody")}</Notice>
      <Link to="/soc" className="mt-5 inline-block text-accent hover:underline">{t("module.backToSoc")}</Link>
    </div>
  );
}
