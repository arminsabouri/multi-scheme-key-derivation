{
  perSystem =
    {
      config,
      pkgs,
      pythonSet,
      workspace,
      ...
    }:
    let
      editablePythonSet = pythonSet.overrideScope (
        workspace.mkEditablePyprojectOverlay { root = "$REPO_ROOT"; }
      );
      virtualenv = editablePythonSet.mkVirtualEnv "mksd-dev-env" workspace.deps.all;
    in
    {
      devShells.default = pkgs.mkShell {
        packages = [
          virtualenv
          config.treefmt.build.wrapper
          pkgs.uv
          pkgs.just
          pkgs.ruff
          pkgs.mypy
          pkgs.nixfmt
        ];

        env = {
          # Nix builds the environment, so uv must not sync or download anything.
          UV_NO_SYNC = "1";
          UV_PROJECT_ENVIRONMENT = virtualenv;
          UV_PYTHON = "${virtualenv}/bin/python";
          UV_PYTHON_DOWNLOADS = "never";
        };

        shellHook = ''
          unset PYTHONPATH
          export REPO_ROOT=$(git rev-parse --show-toplevel)
        '';
      };
    };
}
