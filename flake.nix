{
  description = "igloo.ko: the IGLOO out-of-tree kernel module, cross-built against linux_builder's kernels";

  nixConfig = {
    extra-substituters = [ "https://rehosting-tools.cachix.org" ];
    extra-trusted-public-keys = [
      "rehosting-tools.cachix.org-1:iNKSaFwG7MfGn6Fk7oTmIcLHqfffQ+cQIE5gWc6MlY0="
    ];
  };

  inputs = {
    # The kernels, as DERIVATIONS -- not as a kernel-devel tarball.
    #
    # This is the whole change. The Docker path downloads
    # kernel-devel-all.tar.gz from a linux_builder release, unpacks it to a
    # scratch directory and builds against whatever is there. Two things are
    # wrong with that, and only one of them is obvious:
    #
    #  1. Nothing ties the unpacked tree to the kernel the module will be
    #     inserted into. The pin was a release TAG, which is a label rather
    #     than an identity: rebuild that tag with a drifted toolchain image and
    #     you get a different ABI under the same name.
    #
    #  2. A nix-built kernel-devel tree is not consumable from a non-nix
    #     container AT ALL. It ships prebuilt host tools, and those are linked
    #     against the Nix store -- `scripts/basic/fixdep` requests interpreter
    #     /nix/store/...-glibc-2.39-52/lib/ld-linux-x86-64.so.2. Inside
    #     embedded-toolchains (Ubuntu, no /nix/store) every target died within
    #     seconds of `make` starting. That is not a bug to fix in the tarball;
    #     it is what "prebuilt host tools" means.
    #
    # Taking the flake makes the kernel derivation the input, so ARCH,
    # CROSS_COMPILE and the compiler all come from the kernel itself and a
    # mismatched (kernel, module) pair stops being representable.
    # A REAL version, not a nixdev_* prerelease: linux_builder v4.0.1 is the
    # first release cut by its nix path, and the first whose kernels are all
    # boot-tested. (nixdev_0.1.0's 4.10/x86_64 built, linked, packaged and did
    # not boot -- binutils >= 2.31 emits R_X86_64_PLT32, which Linux only
    # learned in 4.16.)
    #
    # A module is only as good as the kernel it is paired with, so this pin
    # moves with the kernels rather than lagging them. Penguin checks the
    # pairing: the store paths in kernels/BUILT_AGAINST.txt must be the
    # kernels its own linux-builder pin resolves, so a Penguin repin of
    # linux_builder needs a driver release built against the same tag.
    linux-builder.url = "github:rehosting/linux_builder/v4.0.4";

    # Follow, do not re-pin. buildModule reads the toolchain out of the
    # kernel's passthru, so the compiler is already whatever built the kernel;
    # following just avoids evaluating a second kernelsmith and a second
    # nixpkgs to reach the same store paths.
    kernelsmith.follows = "linux-builder/kernelsmith";
    nixpkgs.follows = "linux-builder/nixpkgs";
  };

  outputs =
    { self, nixpkgs, kernelsmith, linux-builder }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      inherit (pkgs) lib;

      lbPkgs = linux-builder.packages.${system};

      # The matrix is DERIVED from linux_builder, not restated here.
      #
      # build.sh carries its own TARGETS and VERSIONS lists, which have to be
      # kept in step with linux_builder's configs/ by hand; when they drift the
      # symptom is a silent "SKIPPED (No kernel config)" line in a log nobody
      # reads. Reading the kernel cells out of the flake means this repo builds
      # for exactly the kernels that exist, always.
      #
      # The version component must start with a digit so `kernel-devel-all`
      # is not mistaken for a cell named devel/all.
      parse = name:
        let m = builtins.match "kernel-([0-9][^-]*)-(.+)" name; in
        if m == null then null else {
          version = builtins.elemAt m 0;
          target = builtins.elemAt m 1;
          kernel = lbPkgs.${name};
        };

      # An empty matrix would make `nix build .#all` and the release tarball
      # succeed while shipping nothing at all. Guard inline rather than as a
      # separate `assert` binding: an unreferenced let-binding is never forced,
      # so a standalone assertion here would silently never run.
      kernelCells =
        let found = builtins.filter (c: c != null) (map parse (builtins.attrNames lbPkgs));
        in if found == [ ] then
          throw "no kernel-<version>-<target> outputs in linux_builder; the naming convention changed"
        else found;

      mkModule = import ./nix/module.nix { inherit pkgs kernelsmith; };
      artifacts = import ./nix/artifacts.nix {
        inherit pkgs;
        # The rehosting FORK of dwarf2json, pinned once in linux_builder and
        # reused here rather than re-derived. See nix/artifacts.nix.
        inherit (lbPkgs) dwarf2json;
      };
      releaseLib = import ./nix/release.nix { inherit pkgs; };

      # Per cell: the unstripped module, the ISF taken from it, and the
      # stripped copy that ships.
      mkCells = testKnobs: map
        (c:
          let
            module = mkModule {
              inherit (c) kernel version target;
              inherit testKnobs;
              src = self;
            };
          in
          c // {
            inherit module;
            isf = artifacts.isf { inherit module; inherit (c) version target; };
            ko = artifacts.stripped { inherit module; inherit (c) kernel version target; };
          })
        kernelCells;
      cells = mkCells false;

      cellName = c: "${c.version}-${c.target}";

      # Individually addressable, so a single broken arch can be reached
      # without rebuilding the whole matrix to see one compiler error.
      #
      # kernels-<cell> is the release tree (see `kernels` below) holding just
      # that cell. penguin takes it as its igloo-driver input
      # (--override-input igloo-driver path:...), which is how the guest
      # tests in .github/workflows/guest-tests.yml put this tree's module into
      # a penguin image without building the other 18 cells.
      perCell = lib.listToAttrs (lib.concatMap
        (c: [
          (lib.nameValuePair "igloo-${cellName c}" c.module)
          (lib.nameValuePair "isf-${cellName c}" c.isf)
          (lib.nameValuePair "ko-${cellName c}" c.ko)
          (lib.nameValuePair "kernels-${cellName c}"
            (releaseLib.tree { linuxBuilder = linux-builder; cells = [ c ]; }))
        ])
        cells)
      # kernels-test-knobs-<cell>: one cell of kernels-test-knobs (below).
      // lib.listToAttrs (map
        (c: lib.nameValuePair "kernels-test-knobs-${cellName c}"
          (releaseLib.tree { linuxBuilder = linux-builder; cells = [ c ]; }))
        (mkCells true));

    in
    {
      packages.${system} = perCell // {
        default = perCell."igloo-6.13-armel";

        # Every module, in one derivation, for CI.
        all = pkgs.linkFarm "igloo-driver-all"
          (map (c: { name = cellName c; path = c.module; }) cells);

        # The release artifact, drop-in for the Docker build's.
        igloo_driver = releaseLib.tarball {
          linuxBuilder = linux-builder;
          inherit cells;
        };

        # The same payload as a directory, for Nix consumers that would
        # otherwise tar it here and untar it there.
        kernels = releaseLib.tree {
          linuxBuilder = linux-builder;
          inherit cells;
        };

        # The same tree built with IGLOO_TEST_KNOBS=1: test-only module
        # parameters that force the portal's fallback paths (see
        # src/portal/portal.c). For tests only; never released. One cell:
        # kernels-test-knobs-<cell>.
        kernels-test-knobs = releaseLib.tree {
          linuxBuilder = linux-builder;
          cells = mkCells true;
        };

        # Every module's ELF class, byte order and machine must match what its
        # target name claims. Cheap, and the only check that catches a cell
        # which compiles cleanly and produces the wrong machine's object --
        # linux_builder shipped two such bugs before adding the equivalent.
        shape-check = import ./nix/shape.nix { inherit pkgs; } { inherit cells; };

        # Every module's modversion CRCs must agree with its kernel's
        # Module.symvers. Taking the kernel as a build input makes the INPUTS
        # right structurally; this proves the OUTPUT is, which is a different
        # claim -- see nix/modversions.nix.
        modversions-check = import ./nix/modversions.nix { inherit pkgs; } { inherit cells; };
      };

      # The (version, target) pairs this flake builds for, as data. Useful for
      # CI to enumerate without hardcoding a matrix.
      matrix.${system} = map (c: { inherit (c) version target; }) kernelCells;

      checks.${system} = {
        inherit (self.packages.${system}) shape-check modversions-check;
      };

      # Build igloo.ko against an ARBITRARY kernelsmith-built kernel, not just
      # one of linux_builder's cells.
      #
      # This is the seam for where the driver is heading: fewer changes carried
      # as kernel patches, more of the delta living in the module, and
      # eventually igloo.ko loading into a stock upstream kernel. Anything that
      # can hand over a `buildKernel` derivation can build a matching module
      # today, without this repo enumerating that kernel anywhere:
      #
      #   igloo.lib.x86_64-linux.buildFor {
      #     kernel = kernelsmith.buildKernel { ... };
      #     version = "6.6"; target = "armel";
      #   }
      #
      # version/target are labels here -- ARCH, CROSS_COMPILE and the compiler
      # all still come from the kernel's passthru.
      lib.${system}.buildFor = { kernel, version ? "0", target ? "unknown" }:
        mkModule { inherit kernel version target; src = self; };

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [ gnumake python3 bc ];
        shellHook = ''
          echo "igloo_driver (nix)"
          # NB: cell names contain a '.', which nix parses as an attrpath
          # separator -- quote the attribute or it fails to resolve.
          echo '  nix build .#packages.x86_64-linux."igloo-6.13-armel"   one module'
          echo "  nix build .#all                                       every module"
          echo "  nix build .#igloo_driver                              the release tarball"
          echo "  nix flake check                                       shapes match target names"
        '';
      };
    };
}
