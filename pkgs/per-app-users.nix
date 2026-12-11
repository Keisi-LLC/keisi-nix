{ lib }:

# The per-app-users version of a shell script (services.keisi.perAppUsers).
#
# keisi-deploy.sh and keisi-stage.sh are written for the shared `apps` user,
# and with the option off they go into the store exactly as they are. With it
# on, the package builds its text from the same file through `rewrite`: a
# list of exact edits, each of which must still match the file the number of
# times it says, or evaluation fails with the edit that no longer matches.
# A later change to the script that moves or rewords one of these lines
# therefore stops the build of every per-app-users box until the edit is
# brought along, instead of quietly leaving an `apps` behind.
#
# After the edits, the text must not name the `apps` user anywhere a user
# goes (setpriv, install -o/-g, User=/Group=, "as apps", `apps` in
# backquotes, apps-owned): a new use of the shared user added to the script
# later, which no edit knows about, fails the same way.
let
  count = needle: text: builtins.length (lib.splitString needle text) - 1;

  # One edit: replace `from` by `to`; `from` must occur exactly `times` times.
  edit = name: text: { from, to, times ? 1 }:
    let n = count from text; in
    if n != times then
      throw ''
        ${name}: a per-app-users edit no longer matches (expected ${toString times}, found ${toString n}):
        ${from}
        Update pkgs/${name}'s per-app-users edits together with the script.''
    else
      builtins.replaceStrings [ from ] [ to ] text;

  # What naming the shared user looks like in these scripts.
  sharedUser = [
    "[=`]apps([^a-z/.=(-]|$)"   # --reuid=apps, User=apps, `apps`
    "-[og] apps([^a-z]|$)"       # install -o apps -g apps
    "(^|[^a-z])as_?apps([^a-z]|$)" # as apps, as_apps
    "apps-owned"
  ];
  mentions = text: re: builtins.length (builtins.split re text) > 1;
in
{
  # rewrite <file name> <edits> <text>: the text with every edit applied.
  rewrite = name: edits: text:
    let
      out = lib.foldl' (edit name) text edits;
      left = lib.filter (mentions out) sharedUser;
    in
    if left != [ ] then
      throw ''
        ${name}: after its per-app-users edits the script still names the shared `apps` user
        (matching ${lib.concatStringsSep ", " left}). Add an edit for it in pkgs/${name}.''
    else out;
}
