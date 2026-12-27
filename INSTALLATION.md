# Installer OBSIDIAN NEXUS

## Windows : l'installateur ONX-Installer.exe

1. Installez **Docker Desktop** : https://docs.docker.com/desktop/setup/install/windows-install/
   (si vous l'oubliez, l'installateur propose de l'installer avec winget). Lancez-le une fois et
   acceptez ses conditions.
2. Téléchargez **ONX-Installer.exe** :
   https://github.com/lunatic92i/obsidian-nexus/raw/ccr-24911bf7-8qz64g/windows/dist/ONX-Installer.exe
3. Double-cliquez dessus et choisissez **1 Installer**. Répondez « o » si vous voulez les données de
   démonstration.

L'installateur télécharge la plateforme (git n'est pas nécessaire), génère les secrets, crée le
certificat HTTPS, choisit des ports libres, règle Docker pour OpenSearch, démarre les services, puis
ouvre la console dans le navigateur. L'adresse, l'utilisateur et le mot de passe de première
connexion s'affichent et sont enregistrés dans `Acces-ONX.txt`.

Le même programme sert ensuite à tout gérer : mettre à jour, démarrer, arrêter, ouvrir la console,
voir l'état et les journaux, désinstaller. Les fichiers sont dans `%LOCALAPPDATA%\ObsidianNexus`.
En ligne de commande : `ONX-Installer.exe install --demo`, `start`, `stop`, `status`, `logs`, `open`,
`uninstall`.

Le programme n'est pas signé : au premier lancement, Windows SmartScreen peut afficher « Windows a
protégé votre ordinateur ». Cliquez sur **Informations complémentaires**, puis **Exécuter quand même**.
Docker Desktop doit disposer d'environ 6 Go de mémoire (Settings, Resources).

## Linux et macOS

### Ce qu'il faut

* Linux (ou macOS) avec **Docker** et **Docker Compose v2** : https://docs.docker.com/engine/install/
* 6 Go de RAM et environ 10 Go de disque
* `git`, `curl` et `openssl` (présents sur la plupart des systèmes)

### Installation en une commande

```sh
curl -fsSL https://raw.githubusercontent.com/lunatic92i/obsidian-nexus/ccr-24911bf7-8qz64g/install.sh | bash
```

Ou, si vous préférez cloner vous-même :

```sh
git clone -b ccr-24911bf7-8qz64g https://github.com/lunatic92i/obsidian-nexus.git
cd obsidian-nexus
./install.sh
```

Pour une démonstration avec des données d'exemple (toutes marquées DEMO), ajoutez `--demo` :

```sh
./install.sh --demo
```

Le script fait tout le reste : il vérifie les prérequis, génère tous les mots de passe et clés au
hasard dans `.env`, crée un certificat HTTPS, construit et démarre les services, attend qu'ils soient
prêts et protège le journal d'audit. La première fois, comptez 5 à 15 minutes.

À la fin, il affiche l'adresse, l'utilisateur `admin` et le mot de passe de première connexion.
Ouvrez l'adresse dans le navigateur (acceptez l'avertissement du certificat autosigné), connectez-vous,
choisissez un nouveau mot de passe, puis activez la double authentification dans *Settings*.

### Options utiles

| Commande | Effet |
|---|---|
| `./install.sh --domain onx.mon-entreprise.local` | Nom du serveur (adresse et certificat) |
| `./install.sh --http-port 8080 --https-port 8443` | Autres ports si 80 ou 443 sont déjà utilisés |
| `./install.sh --status` | État des services |
| `./install.sh --logs` | Suivre les journaux de l'API et du worker |
| `./install.sh --stop` / `--start` | Arrêter / redémarrer (les données sont conservées) |
| `git pull && ./install.sh` | Mettre à jour (données et secrets conservés) |
| `./install.sh --no-build` | Utiliser des images déjà construites ou chargées (serveur sans Internet) |
| `./install.sh --uninstall` | Tout supprimer, y compris les données (confirmation demandée) |

## En cas de problème

* **« port … is already in use »** : relancez avec `--http-port 8080 --https-port 8443`.
* **« Docker is installed but not reachable »** : démarrez Docker, ou ajoutez votre utilisateur au groupe
  `docker` (`sudo usermod -aG docker $USER`) puis reconnectez-vous.
* **Un service ne démarre pas** : `./install.sh --status` et `./install.sh --logs`, corrigez la cause,
  puis relancez `./install.sh` : rien n'est perdu.
* **Mot de passe administrateur perdu avant la première connexion** : il est dans `.env`
  (`ONX_BOOTSTRAP_ADMIN_PASSWORD`). Gardez ce fichier secret : il contient toutes les clés.

Pour aller plus loin (vrai certificat, SSO, outils de scan, supervision, sauvegardes, Kubernetes) :
`documentation/03-installation.md` et `documentation/04-operations.md`.
