# Stable production baseline or pinned development compatibility target.
# Importing this derivation never changes the host's running service.
{
  pkgs,
  development ? false,
}:
let
  version = if development then "1.59.3-dev" else "1.58.2";
  # Stable is the nm-1-58 branch at its finished 1.58.2 release notes; upstream
  # has not tagged 1.58.2 yet. Move to the tag when it exists.
  revision =
    if development then
      "3f17e8ad6ab0ccc1f9ddbf67b67e8640b3778bf5"
    else
      "f725ea7ad13f369fc87a4d9b5b0b0e3f1d7897aa";
  fixes =
    if development then
      [ ]
    else
      [
        {
          revision = "cca7761701c6c727bcfdf2e7517a73220ba6df4c";
          hash = "sha256-NQcPQKBZEW86+bwSnieUU/ln9Hp/GR65k7CvbyGcds8=";
          purpose = "Accept peaplabel=0 in supplicant configuration verification";
        }
      ];
  # BPF cannot accept the host compiler wrapper's stack/zero-register hardening
  # flags. Only this BPF compiler drops them; NM's native C build stays hardened.
  bpfClang = pkgs.writeShellScript "clang-bpf" ''
    NIX_HARDENING_ENABLE= exec ${pkgs.clang}/bin/clang "$@"
  '';
  provenance = pkgs.writeText "networkmanager-provenance.json" (
    builtins.toJSON {
      inherit version revision fixes;
      upstream = "https://github.com/NetworkManager/NetworkManager";
    }
  );
in
pkgs.networkmanager.overrideAttrs (old: {
  inherit version;
  src = pkgs.fetchurl {
    name = "NetworkManager-${version}.tar.gz";
    url = "https://codeload.github.com/NetworkManager/NetworkManager/tar.gz/${revision}";
    hash =
      if development then
        "sha256-fx6H0mWpjWOBUNxvpsZSDdx+ryjZFcc4ZKENErRplgA="
      else
        "sha256-i0P+mT96QkcqVdUowVh86hzBWYBTVpSySK/U7ucyoNY=";
  };
  patches =
    (builtins.filter (patch: !(pkgs.lib.hasSuffix "-fix-paths.patch" (toString patch))) (
      old.patches or [ ]
    ))
    ++ [
      (pkgs.replaceVars ./networkmanager-fix-paths.patch {
        inherit (pkgs) runtimeShell ethtool gnused;
      })
    ]
    ++ map (
      fix:
      pkgs.fetchpatch {
        url = "https://github.com/NetworkManager/NetworkManager/commit/${fix.revision}.patch";
        # Development release notes do not apply to the stable tree.
        excludes = [ "NEWS" ];
        inherit (fix) hash;
      }
    ) fixes;
  # 1.58 builds CLAT by default (runtime opt-in); retain it rather than disabling
  # new features just to reuse the older Nixpkgs recipe.
  buildInputs = old.buildInputs ++ [
    pkgs.libbpf
    pkgs.slang
  ];
  nativeBuildInputs = old.nativeBuildInputs ++ [
    pkgs.clang
    pkgs.bpftools
  ];
  mesonFlags = builtins.filter (flag: flag != "-Dtests=no") old.mesonFlags ++ [ "-Dtests=yes" ];
  postPatch = (old.postPatch or "") + ''
    substituteInPlace src/core/bpf/meson.build \
      --replace-fail "find_program('clang'," "find_program('${bpfClang}',"
  '';
  # Pure upstream suites: the full suite requires privileged networking.
  doCheck = true;
  checkPhase = ''
    runHook preCheck
    meson test --no-rebuild --print-errorlogs supplicant/test-supplicant-config test-devices-wifi
    runHook postCheck
  '';
  postInstall = (old.postInstall or "") + ''
    install -Dm444 ${provenance} $out/share/nm-daemon/networkmanager-provenance.json
  '';
  passthru = (old.passthru or { }) // {
    nmDaemonProvenance = {
      inherit
        version
        revision
        fixes
        development
        ;
    };
  };
})
