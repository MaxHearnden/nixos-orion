{
  inputs = {
    cardgames = {
      flake = false;
      url = "git+ssh://git@github.com/MaxHearnden/cardgen.js";
    };
    pentagony = {
      inputs.nixpkgs.follows = "nixpkgs";
      url = "git+ssh://git@github.com/MaxHearnden/cardgen.js?ref=pentagony&dir=pentagony";
    };
    compsoc-website = {
      flake = false;
      url = "github:MaxHearnden/Compsoc-Website-cobalt";
    };
    cspc = {
      inputs.nixpkgs.follows = "nixpkgs";
      url = "github:MaxHearnden/cspc";
    };
    nixos-kexec = {
      flake = false;
      url = "github:MaxHearnden/nixos-kexec";
    };
    nixpkgs.url = "https://channels.nixos.org/nixos-26.11/nixexprs.tar.zst";
    nixpkgs-unstable.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.zst";
  };

  outputs = { nixpkgs, nixpkgs-unstable, self, ... }@inputs:
  let
    inherit (nixpkgs) legacyPackages lib;
    libVersionInfoOverlay =
      import "${nixpkgs-unstable}/lib/flake-version-info.nix" nixpkgs-unstable;
    pkgs-unstable = nixpkgs-unstable.legacyPackages;
  in {
    nixosConfigurations = {
      orion = lib.nixosSystem {
        modules = [
          ./configuration.nix
        ];
        specialArgs = { inherit inputs pkgs-unstable; };
        system = "aarch64-linux";
      };
      web-vm = lib.nixosSystem {
        modules = [
          ./vm.nix
        ];
        specialArgs = { inherit inputs; };
        system = "aarch64-linux";
      };
    };
    packages = lib.genAttrs lib.systems.flakeExposed (system: {
      default = (lib.nixosSystem {
        modules = [
          ./configuration.nix
        ];
        specialArgs = {
          inherit inputs;
          pkgs-unstable = nixpkgs-unstable.legacyPackages;
        };
        inherit system;
      }).config.system.build.vm;
      networking =
        let
          nixos-system = (lib.nixosSystem {
            modules = [
              ./configuration.nix
              {
                boot.binfmt.emulatedSystems = lib.mkForce [];
              }
            ];
            specialArgs = {
              inherit inputs;
              pkgs-unstable = nixpkgs-unstable.legacyPackages;
            };
            inherit system;
          });
        in nixos-system.pkgs.runCommand "network-config" {} ''
          mkdir $out
          cp ${nixos-system.config.environment.etc."unbound/unbound.conf".source} $out/unbound.conf
          cp ${nixos-system.config.environment.etc."dnsdist/dnsdist.conf".source} $out/dnsdist.conf
          cp ${lib.lists.last (lib.strings.splitString " " nixos-system.config.systemd.services.dnsmasq.serviceConfig.ExecStart)} $out/dnsmasq.conf
          cp ${lib.lists.last nixos-system.config.systemd.services.nftables.serviceConfig.ExecStart} $out/nftables
          cp ${nixos-system.config.systemd.network.units."10-enp49s0.network".unit}/* $out/enp49s0.network
          cp ${nixos-system.config.systemd.units."unbound.service".unit}/* $out/unbound.service
          cp ${nixos-system.config.systemd.units."dnsmasq.service".unit}/* $out/dnsmasq.service
          cp ${nixos-system.config.systemd.units."dnsdist.service".unit}/* $out/dnsdist.service
          tar -acf network-archive.tar.xz -C $out .
          cp network-archive.tar.xz $out
        '';
    });
  };
}
