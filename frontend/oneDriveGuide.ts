// Public Microsoft cloud endpoints only. Never accept an arbitrary token host.
const clouds = [
  ["Commercial and GCC", "login.microsoftonline.com", "graph.microsoft.com"],
  ["US Government GCC High", "login.microsoftonline.us", "graph.microsoft.us"],
  ["US Government DoD", "login.microsoftonline.us", "dod-graph.microsoft.us"],
  [
    "China (21Vianet)",
    "login.chinacloudapi.cn",
    "microsoftgraph.chinacloudapi.cn",
  ],
];
export function initOneDriveGuide() {
  const guide = document.getElementById("onedrive-setup")!;
  const note = document.createElement("p");
  note.textContent =
    "Optional setup guide. Create your Passman account first. Use the enrolled Infrastructure vault to configure uploads. Never paste credentials or sharing links into this guide.";
  const label = document.createElement("label");
  label.textContent = "Microsoft cloud ";
  const select = document.createElement("select");
  clouds.forEach(([name], i) => select.add(new Option(name, String(i))));
  label.append(select);
  const endpoints = document.createElement("p");
  function show() {
    const [, authority, graph] = clouds[select.selectedIndex];
    endpoints.textContent = `Authority https://${authority} · Graph https://${graph}. Check API availability with your tenant administrator.`;
  }
  select.onchange = show;
  show();
  const list = document.createElement("ol");
  for (const text of [
    "Create a dedicated folder in OneDrive for Business. Record its drive and folder IDs. A sharing link alone cannot authorize backups.",
    "In the tenant’s Entra admin center, open App registrations → New registration. Create separate single-tenant writer and reader apps. Leave redirect URIs empty. Record the tenant and client IDs.",
    "For each app, choose API permissions → Add a permission → Microsoft Graph → Application permissions → Files.SelectedOperations.Selected. Request admin consent.",
    "Have an administrator grant each app access to just the backup folder via POST /drives/{drive-id}/items/{folder-id}/permissions. Grant read to the reader and write to the uploader. Write also allows listing, modifying and deleting files.",
    "Create a client secret in each app. In Infrastructure, save the destination and both credentials. Verify a new personal backup before enabling uploads. Record expiry dates and replace credentials before they expire.",
    "Keep the writer credential on the backup host and the reader credential with recovery admins. Verify folder isolation before enabling uploads. Keep independent offline copies.",
  ]) {
    const li = document.createElement("li");
    li.textContent = text;
    list.append(li);
  }
  guide.append(note, label, endpoints, list);
}
