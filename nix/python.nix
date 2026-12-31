# Builds the Python packages from uv.lock and passes them to the other modules.
{ inputs, lib, ... }:
let
  workspace = inputs.uv2nix.lib.workspace.loadWorkspace { workspaceRoot = ../.; };
in
{
  perSystem =
    { pkgs, pythonSet, ... }:
    {
      _module.args = {
        inherit workspace;
        pythonSet =
          (pkgs.callPackage inputs.pyproject-nix.build.packages { python = pkgs.python312; }).overrideScope
            (
              lib.composeManyExtensions [
                inputs.pyproject-build-systems.overlays.wheel
                (workspace.mkPyprojectOverlay { sourcePreference = "wheel"; })
                (import ./tests.nix { inherit pkgs workspace; })
              ]
            );
      };

      packages.default = pythonSet.mkVirtualEnv "mksd-env" workspace.deps.default;
    };
}
