# Overlay adding the test derivations to `mksd.passthru.tests`. They are separate
# because pyproject.nix builds have no access to the test dependencies.
{ pkgs, workspace }:
final: prev: {
  mksd = prev.mksd.overrideAttrs (old: {
    passthru = old.passthru // {
      tests = {
        lint = pkgs.stdenv.mkDerivation {
          name = "${final.mksd.name}-lint";
          inherit (final.mksd) src;
          nativeBuildInputs = [
            pkgs.just
            pkgs.ruff
            pkgs.mypy
          ];
          dontConfigure = true;
          buildPhase = ''
            runHook preBuild
            just lint
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            touch $out
            runHook postInstall
          '';
        };

        # The output is the HTML coverage report.
        coverage = pkgs.stdenv.mkDerivation {
          name = "${final.mksd.name}-coverage";
          inherit (final.mksd) src;
          nativeBuildInputs = [
            pkgs.just
            (final.mkVirtualEnv "mksd-test-env" workspace.deps.all)
          ];
          dontConfigure = true;
          buildPhase = ''
            runHook preBuild
            just coverage
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            coverage html -d $out
            runHook postInstall
          '';
        };
      };
    };
  });
}
