import { Navigate, Route, Routes } from "react-router-dom";
import { Shell } from "./components/Shell";
import { Empty, Loading } from "./components/ui";
import { useI18n } from "./lib/i18n";
import { useSession } from "./lib/session";
import { IncidentPage } from "./pages/Incident";
import { Incidents } from "./pages/Incidents";
import { Learning } from "./pages/Learning";
import { Login } from "./pages/Login";
import { Overview } from "./pages/Overview";
import { Planned } from "./pages/Planned";
import { Settings } from "./pages/Settings";

export function App() {
  const { me, loading } = useSession();
  const { t } = useI18n();
  if (loading) return <main className="mx-auto max-w-md pt-32"><Loading rows={3} /></main>;
  if (!me) return <Login />;
  return (
    <Shell key={`${me.id}/${me.role}`}>
      <Routes>
        <Route path="/" element={<Navigate to="/soc" replace />} />
        <Route path="/soc" element={<Overview />} />
        <Route path="/soc/incidents" element={<Incidents />} />
        <Route path="/soc/incidents/:id" element={<IncidentPage />} />
        <Route path="/soc/learning" element={<Learning />} />
        <Route path="/settings/:tab?" element={<Settings />} />
        <Route path="/modules/:key" element={<Planned />} />
        <Route path="*" element={<Empty title={t("error.notFound")} />} />
      </Routes>
    </Shell>
  );
}
