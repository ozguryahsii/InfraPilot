// İlk boyamadan önce temayı uygular (CSP nedeniyle satır içi değil).
try {
  document.documentElement.dataset.theme = localStorage.getItem("infrapilot.theme") === "light" ? "light" : "dark";
} catch {
  document.documentElement.dataset.theme = "dark";
}
