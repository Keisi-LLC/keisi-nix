# pgBackRest 2.60.2 until nixpkgs has it.
#
# NixOS 26.11 ships 2.58.0, which does not know PostgreSQL 19 (support came
# with 2.59). This is the recipe of https://github.com/NixOS/nixpkgs/pull/589381
# as an override. It steps aside by itself once nixpkgs is at 2.60.2 or
# later; delete it then. Until then new pgBackRest releases, security fixes
# included, are ours to follow.
final: prev:
{
  pgbackrest = if prev.lib.versionAtLeast prev.pgbackrest.version "2.60.2" then prev.pgbackrest else prev.pgbackrest.overrideAttrs (old: {
    version = "2.60.2";
    src = final.fetchFromGitHub {
      owner = "pgbackrest";
      repo = "pgbackrest";
      tag = "release/2.60.2";
      hash = "sha256-wIu8rKAIP2CM/UNLapOQLSwllrrEs1UTyHf+9cinZac=";
    };
    # The source ships a build/ directory of its own, which meson's default
    # build directory would land in.
    mesonBuildDir = "../build";
    postPatch = (old.postPatch or "") + ''
      patchShebangs --build build/build.py
    '';
    # The code generator needs PyYAML.
    nativeBuildInputs =
      builtins.filter (p: (p.pname or "") != "python3") old.nativeBuildInputs
      ++ [ (final.python3.withPackages (ps: [ ps.pyyaml ])) ];
    buildInputs = old.buildInputs
      ++ final.lib.optionals final.stdenv.hostPlatform.isLinux [ final.systemdLibs ];
  });
}
