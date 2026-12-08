# Compilation de W3Panel : le front (Vite, web/) passe toujours avant Go, qui l'intègre
# au binaire depuis internal/frontend/dist (décision G-038, docs/doc_architecture.md).
#
#   make front   dépendances npm (si package-lock.json a changé) puis build Vite
#   make build   front, puis les binaires dans build/bin/
#   make test    front, tests du plugin Vite, go vet, gofmt, go test
#   make deb     paquet Debian (packaging/build-deb.sh, qui compile aussi le front)
#   make clean   supprime build/, le front compilé et web/node_modules
#
# Node.js ^20.19 ou ≥ 22.12 est nécessaire pour compiler, jamais sur le serveur.

GO     ?= go
NPM    ?= npm
CMDS   := w3panel w3paneld w3panel-api
DIST   := internal/frontend/dist

.PHONY: front build test deb clean

# npm ci réinstalle exactement le fichier de verrouillage, sans scripts d'installation.
web/node_modules/.package-lock.json: web/package-lock.json
	cd web && $(NPM) ci --ignore-scripts --no-audit --no-fund

front: web/node_modules/.package-lock.json
	cd web && $(NPM) run build

build: front
	@mkdir -p build/bin
	for c in $(CMDS); do CGO_ENABLED=0 $(GO) build -trimpath -o build/bin/$$c ./cmd/$$c || exit 1; done

test: front
	cd web && $(NPM) test
	$(GO) vet ./...
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt :" $$out; exit 1; fi
	# Paquet panel ≈ 9 min seul : la limite de 10 min par défaut de go test était atteinte sous la
	# charge de toute la suite (G-332).
	$(GO) test -timeout 30m ./...

deb:
	packaging/build-deb.sh

clean:
	rm -rf build web/node_modules
	find $(DIST)/templates $(DIST)/assets -mindepth 1 ! -name .keep -exec rm -rf {} +
	rm -f $(DIST)/build.json
