# hdt-sim : simulation du cadre hybride PQC + cryptographie légère pour les jumeaux numériques de santé

Ce dépôt contient tout le code de la partie expérimentale du mémoire
(chapitre 6 « Simulation », résultats au chapitre 7 « Évaluation »).
Ce guide explique tout, **du début à la fin** : ce que fait la simulation,
comment l'installer sur Windows 11, comment obtenir ML-KEM-512 avec liboqs,
comment remplir la calibration Cortex-M4, et comment produire chaque
tableau et chaque figure du chapitre 7.

---

## 0. L'idée en une page

La simulation a **trois niveaux**, qui correspondent à la contribution C2
(« bancs d'essai PQC sur plateformes émulées représentatives du matériel IoT
médical (Cortex-M4), validés par les résultats matériels publiés ») :

| Niveau | Ce qui est fait | Où |
|---|---|---|
| **1. Primitives sur Cortex-M4 émulé** | pqm4 compilé pour la carte `mps2-an386` (Cortex-M4) et exécuté dans QEMU : tests de bon fonctionnement, **pile** et **taille de code**. Les **cycles** viennent des résultats matériels publiés de pqm4 (QEMU ne compte pas les cycles de façon fiable). | `level1/`, `tools/import_pqm4.py` |
| **2. Protocoles** | P1 à P5 du chapitre 5 sont **réellement exécutés** en Python (vraies clés, vrais chiffrés, vraies signatures). Le temps du capteur est remplacé par le temps Cortex-M4 calibré, et le temps de la passerelle est mesuré sur votre PC. | `hdtsim/`, `experiments/e1…`, `e2_e3…` |
| **3. Système** | Les deux prototypes (C4), la télésurveillance (RPM) et l'hôpital intelligent, sous forme de **simulation à événements discrets** : liens BLE/Wi-Fi (débit, délai, gigue, pertes), file d'attente de la passerelle, jumeau numérique avec règle d'alarme SpO2 sur données réelles BIDMC. | `sim/system.py`, `experiments/e4_e7…` |

**Règle d'or : aucun chiffre inventé.** Tant qu'une valeur de calibration
vaut 0, les expériences s'arrêtent avec un message clair. Le mode
`--mode host` permet de tester le code sans calibration, mais ses résultats
portent la mention « NOT VALID » et ne doivent pas aller dans le mémoire.

### Ce qui est réel, calibré ou simulé

| Élément | Statut |
|---|---|
| Opérations cryptographiques, tailles des messages, nombre de paquets | **réel** (exécuté) |
| Temps de calcul du capteur | **calibré** (cycles Cortex-M4 publiés ÷ fréquence) |
| Temps de calcul de la passerelle | **mesuré** sur votre machine |
| Énergie | **modèle** : E_cpu = t·V·I, E_radio = octets·e_octet |
| Réseau, files d'attente | **simulé** (événements discrets, graine fixe 2026) |
| Signaux vitaux | **réels** (BIDMC, PhysioNet), sinon signal synthétique signalé comme tel |

---

## 1. Organisation du dépôt

```
hdt-sim/
├── hdtsim/                  bibliothèque : primitives et protocoles
│   ├── keccak.py            SHA3-256, SHAKE256, cSHAKE256, KMAC256 (SP 800-185)
│   ├── ascon.py             Ascon-AEAD128 (SP 800-232), Python pur
│   ├── crypto_backend.py    ECDH, ML-KEM, ML-DSA, SLH-DSA, AEAD, profils C0–C4
│   ├── transport.py         encodage des messages (longueur 2 octets par champ)
│   ├── registration.py      P1 : pseudonyme PID, K_dev, K_SG = KMAC256(K_dev, "pair"||id_G)
│   ├── handshake.py         P2 : variantes A (signée) et B (KEM statique)
│   ├── record.py            P3 (ctr || Ascon, surcoût 24 octets) et P4 (ratchet)
│   ├── calibration.py       conversion opérations → temps et énergie Cortex-M4
│   ├── netem.py             modèle des liens BLE et Wi-Fi
│   ├── twin.py              service jumeau numérique (alarme, archivage AES-256-GCM + SLH-DSA)
│   └── data.py              lecture des données BIDMC
├── sim/system.py            simulation à événements discrets des deux prototypes
├── experiments/             une commande par expérience (E1–E7) + run_all.py
├── tests/                   tests de bon fonctionnement et tests négatifs
├── tools/import_pqm4.py     importe les cycles, la pile et la taille de code de pqm4
├── config/                  TOUS les paramètres (calibration, énergie, expériences)
├── level1/                  guide pqm4 + QEMU (niveau 1)
├── docker/                  optionnel : image reproductible
├── data/                    données BIDMC et vecteurs de test Ascon (à télécharger)
└── results/                 résultats (CSV + PNG), créés par les expériences
```

---

## 2. Installation sur Windows 11 (WSL2 + Ubuntu)

Tout se fait dans **WSL2** (Linux dans Windows), parce que liboqs, pqm4
et QEMU s'installent beaucoup plus simplement sous Linux.

### 2.1 Installer WSL2

Dans PowerShell **en administrateur** :

```powershell
wsl --install -d Ubuntu-24.04
```

Redémarrez, ouvrez « Ubuntu » dans le menu Démarrer, puis choisissez un nom
d'utilisateur et un mot de passe. **Toutes les commandes suivantes se
tapent dans ce terminal Ubuntu.**

Copiez le dossier `hdt-sim` dans votre répertoire Linux (et non dans
`/mnt/c/...`, qui est beaucoup plus lent) :

```bash
cp -r /mnt/c/Users/<VOTRE_NOM>/Downloads/hdt-sim ~/
cd ~/hdt-sim
```

### 2.2 Outils système

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build libssl-dev git \
                    python3 python3-venv python3-dev
```

### 2.3 Environnement Python

```bash
cd ~/hdt-sim
python3 -m venv .venv
source .venv/bin/activate          # à refaire à chaque nouveau terminal
pip install --upgrade pip
pip install "cryptography>=50" matplotlib pytest
```

### 2.4 ML-KEM-512 avec liboqs (obligatoire)

**Pourquoi liboqs ?** La bibliothèque `cryptography` fournit ML-KEM-768 et
ML-KEM-1024, mais **pas ML-KEM-512**, qui est le KEM de vos profils LOW,
BALANCED-A/B et des configurations C1 à C4. liboqs (Open Quantum Safe)
fournit ML-KEM-512 (FIPS 203), ML-DSA (FIPS 204) et SLH-DSA (FIPS 205).
On compile la bibliothèque C, puis on installe son interface Python
`liboqs-python`.

**Règle importante :** la version de `liboqs-python` doit correspondre à
celle de liboqs. On choisit donc d'abord une version, puis on utilise le
**même numéro** pour les deux.

```bash
# 1) choisir la dernière version publiée de liboqs-python
pip index versions liboqs-python     # affiche par ex. "liboqs-python (0.14.1)"
export OQS_VERSION=0.14.0            # <-- même version majeure.mineure que liboqs-python
                                     #     (voir https://github.com/open-quantum-safe/liboqs/releases)

# 2) compiler et installer liboqs (bibliothèque partagée)
cd ~
git clone --depth 1 --branch ${OQS_VERSION} https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build -GNinja -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON
cmake --build liboqs/build
sudo cmake --install liboqs/build     # installe dans /usr/local/lib
sudo ldconfig

# 3) indiquer où se trouve la bibliothèque (à mettre aussi dans ~/.bashrc)
echo 'export LD_LIBRARY_PATH=/usr/local/lib:$LD_LIBRARY_PATH' >> ~/.bashrc
export LD_LIBRARY_PATH=/usr/local/lib:$LD_LIBRARY_PATH

# 4) installer l'interface Python, à la version correspondante
cd ~/hdt-sim && source .venv/bin/activate
pip install "liboqs-python==${OQS_VERSION%.*}.*"
```

> Variante plus simple : les versions récentes de `liboqs-python`
> téléchargent et compilent liboqs automatiquement au premier `import oqs`
> si elles ne le trouvent pas. Si les étapes 2 et 3 posent problème,
> faites seulement `pip install liboqs-python`, puis lancez la vérification
> ci-dessous (le premier lancement prend quelques minutes).

### 2.5 Vérifier l'installation

```bash
python -m hdtsim.crypto_backend
```

Résultat attendu (les versions peuvent différer) :

```
liboqs available      : True
liboqs version        : 0.14.0
liboqs-python version : 0.14.x
pyca PQ fallback      : True
  profile LOW         OK   (liboqs)
  profile BALANCED-A  OK   (liboqs, liboqs)
  ...
  profile C0          OK   (pyca-ecdsa)
```

**Tous les profils doivent afficher OK.** Sinon, le message indique ce qui
manque. Si `MISSING` apparaît pour SLH-DSA, le nom de l'algorithme a
peut-être changé dans votre version de liboqs. Affichez les noms disponibles
avec `python -c "import oqs; print(oqs.get_enabled_sig_mechanisms())"`, puis
ajoutez le bon nom dans `_SLH_NAMES` (`hdtsim/crypto_backend.py`).

> **Mode de développement (pas pour le mémoire).** Sans liboqs, la variable
> `HDTSIM_DEV_SUBSTITUTE=1` remplace ML-KEM-512 par ML-KEM-768 afin de tester
> la logique des protocoles. Un avertissement s'affiche, les résultats sont
> marqués `valid = False`, et `run_all.py` refuse de produire les résultats
> « calibrated » dans ce mode.

---

## 3. Tests (à lancer en premier)

```bash
python -m pytest -q tests
```

Les tests vérifient :

* **les primitives** : SHA3/SHAKE comparés à `hashlib`, KMAC256 comparé à
  l'exemple officiel NIST SP 800-185, et la permutation Ascon comparée au
  vecteur officiel. Ascon-AEAD128 est comparé au **fichier KAT officiel
  SP 800-232** (section 5.2) et à l'implémentation de référence `pyascon`
  (`pip install ascon`) ;
* **les protocoles** : accord des clés pour les 9 profils, aucune opération
  lourde sur le capteur (principe DP3), clés fraîches à chaque session ;
* **les tests négatifs** (pendant exécutable des requêtes ProVerif de
  l'annexe) : modification de M2 ou de M3, rétrogradation du profil (TH10),
  pseudonyme inconnu, fausse passerelle, rejeu et réordonnancement, champ
  `ctr` modifié, falsification sans effet sur l'état, ratchet avec pertes.

Avant de produire les résultats du mémoire, **aucun test ne doit être
« skipped »**, sauf éventuellement `pyascon`. Les tests sautés indiquent
une dépendance ou un fichier manquant.

---

## 4. Calibration Cortex-M4 et énergie (le cœur de la contribution C2)

Deux fichiers, `config/calibration.toml` et `config/energy.toml`, contiennent
tous les chiffres « matériels ». Chaque valeur a un champ `source` que vous
citerez dans le chapitre 6.

### 4.1 Cycles des primitives PQC : automatique avec pqm4

```bash
cd ~
git clone --depth 1 https://github.com/mupq/pqm4.git
cd ~/hdt-sim
python tools/import_pqm4.py cycles ~/pqm4/benchmarks.md
```

L'outil lit les tableaux publiés de pqm4 (mesurés sur une vraie carte
STM32F407 Discovery, Cortex-M4 à 24 MHz sans états d'attente) et remplit
`kem_encaps:ML-KEM-512/768` (implémentation `m4fspeed`) et
`sig_verify:ML-DSA-44/65` (`m4f`). Il écrit la source exacte de chaque
valeur. **Notez le commit de pqm4** (`git -C ~/pqm4 log -1 --format=%h`)
pour le citer.

> Pourquoi seulement *encaps* et *verify* ? Parce que, par conception (DP3),
> le capteur n'exécute jamais keygen, decaps ou sign de ML-KEM / ML-DSA :
> la passerelle s'en charge.

### 4.2 Les autres valeurs : à la main, avec leur source

| Clé dans `calibration.toml` | Où trouver la valeur |
|---|---|
| `ecdh_keygen:P-256`, `ecdh_shared:P-256` (et P-384 pour HIGH) | article ou bibliothèque P-256 temps constant sur Cortex-M4 (par ex. benchmarks d'une implémentation P-256 pour ARMv7-M) |
| `sig_verify:ECDSA-P-256` | même source (base classique C0) |
| `[aead] "Ascon-AEAD128"` : `per_call`, `per_byte` | benchmarks de l'implémentation `armv7m` d'ascon-c, ou un article de mesure d'Ascon sur Cortex-M4 |
| `[aead] "AES-128-GCM"` | article de mesure d'AES-GCM sur Cortex-M4 (C0–C2) |
| `kdf`, `hash`, `mac` | KMAC256 / SHA3-256 sur moins de 200 octets ≈ 1 à 2 permutations Keccak-f[1600] ; coût d'une permutation sur M4 (XKCP ARMv7-M ou pqm4) ; `mac` = un appel Ascon sur un texte clair vide |

Pour l'AEAD : `cycles = per_call + per_byte × longueur`. Si un article donne
seulement « cycles/octet pour un message long » et « cycles pour un message
court », on en déduit les deux valeurs.

**Fréquence** : `frequency_hz = 168 MHz` est la cible du tableau
« Performance targets ». Les cycles de pqm4 sont mesurés à 24 MHz pour éviter
les états d'attente de la mémoire flash. Le temps à 168 MHz est donc
légèrement optimiste, et il faut le dire dans la discussion (menace à la
validité).

### 4.3 Énergie (`config/energy.toml`)

```
E_cpu   = (cycles / f) × V × I_run
E_radio = octets_émis × e_tx + octets_reçus × e_rx
e_tx    = V × I_tx × 8 / R_phy        (joules par octet)
```

* `voltage_v`, `i_run_a` : fiche technique du STM32F407 (tableau « Typical
  current consumption in Run mode » à 168 MHz, périphériques désactivés).
* `e_tx_j_per_byte`, `e_rx_j_per_byte` : fiche technique de la radio BLE
  (par ex. nRF52832 : courant TX à 0 dBm et courant RX, débit PHY de 1 Mbit/s).
  Les octets comptés incluent les en-têtes de chaque paquet et les
  retransmissions (« on-air bytes »).

---

## 5. Données

### 5.1 Signaux vitaux BIDMC (PhysioNet)

1. Ouvrez https://physionet.org/content/bidmc/1.0.0/ (licence ODC-BY, libre).
2. Téléchargez le dossier `bidmc_csv/` (ou le zip complet).
3. Copiez les fichiers `bidmc_XX_Numerics.csv` dans `~/hdt-sim/data/bidmc/`.

Chaque enregistrement dure 8 minutes à 1 Hz. Pour couvrir la durée de
l'expérience RPM (3600 s), les patients 01, 02, … sont mis bout à bout. La
colonne `data_source` des résultats indique les patients utilisés. Sans ces
fichiers, un signal synthétique est utilisé et la colonne affiche `SYNTHETIC`.
Ne mettez pas ces résultats dans le mémoire.

### 5.2 Vecteurs de test officiels d'Ascon-AEAD128

Dans le dépôt https://github.com/ascon/ascon-c, cherchez le fichier
`LWC_AEAD_KAT_128_128.txt` de la variante **asconaead128** (SP 800-232),
dans le dossier `crypto_aead/asconaead128/`. Copiez-le dans
`data/ascon_kat/`. Le test `test_ascon_aead128_official_kat` compare alors
notre implémentation aux 1089 vecteurs officiels.
**Ce test doit passer avant toute mesure.** Il garantit que l'Ascon de la
simulation est bien celui de SP 800-232.

---

## 6. Lancer les expériences

```bash
source .venv/bin/activate
python experiments/run_all.py
```

`run_all.py` vérifie les profils, lance les tests, puis E1 à E7. Durée
indicative : 15 à 40 minutes, surtout à cause d'Ascon en Python pur et de
SLH-DSA. Chaque expérience peut aussi être lancée seule :

| Commande | Expériences | Fichiers produits dans `results/calibrated/` |
|---|---|---|
| `python experiments/e1_primitives.py` | **E1** coût de chaque primitive | `e1_gateway.csv` (temps passerelle), `e1_sensor.csv` (cycles et ms capteur + source), `e1_sizes.csv` (tailles des clés, chiffrés, signatures), `e1_level1.csv` (pile, code) |
| `python experiments/e2_e3_protocol.py` | **E2** coût de P1–P5, **E3** variante A contre B | `e2_runs.csv` (30 exécutions × configuration), `e2_summary.csv` (moyenne, écart-type, IC 95 %), `e3_variants.csv`, `e2_handshake_*.png`, `e3_handshake_energy_mj.png` |
| `python experiments/e4_e7_system.py` | **E4** latence d'alarme, **E5** énergie et octets/jour, **E6** passage à l'échelle de la passerelle, **E7** synthèse | `e4_e5_rpm_*.csv`, `e6_hospital_*.csv`, `e7_summary.csv`, `e4_*.png`, `e5_*.png`, `e6_*.png` |

Options communes : `--profiles C0 C3 C4` (sous-ensemble), `--quick`
(test rapide), `--mode host` (développement, résultats non valides).

Chaque exécution ajoute dans `results/<mode>/MANIFEST.txt` les versions
(Python, liboqs, liboqs-python), l'état des profils et les paramètres. C'est
la trace de reproductibilité à citer.

Tous les paramètres (débits, pertes, durée, nombre d'appareils, seuil
SpO2, fréquence du ratchet…) sont dans `config/experiments.toml` et
correspondent aux tableaux du chapitre 6. **Ne changez pas la graine
(`seed = 2026`)** une fois les résultats du mémoire produits.

---

## 7. Comment le code fonctionne, du début à la fin

1. **Enregistrement (P1, `registration.py`).** L'autorité crée pour chaque
   capteur un pseudonyme aléatoire `PID` (16 octets) et une clé `K_dev`
   (32 octets). La passerelle reçoit seulement `K_SG = KMAC256(K_dev, "pair"||id_G)`.
   Elle ne connaît jamais `K_dev`.
2. **Établissement de clé (P2, `handshake.py`).** Deux machines à états,
   `SensorHandshake` et `GatewayHandshake`, échangent M1, M2 et M3 sous forme
   d'octets.
   * *Variante A* : la passerelle signe la transcription avec ML-DSA-44, et
     le capteur vérifie puis encapsule sur la clé éphémère `ek`.
   * *Variante B* : le capteur encapsule dès M1 sur la clé ML-KEM statique
     de la passerelle, ce qui l'authentifie sans signature.
   * Les clés de session `K_up || K_down || K_c` sont dérivées par
     `KMAC256(K_SG, 1 || Z_EC || Z_KEM || tr2)` (SP 800-56C, combinaison
     par concaténation).
   * Chaque opération est enveloppée dans `meter.op(côté, nom)`, qui note
     son nom et son temps hôte.
3. **Calibration (`calibration.py`).** `SensorClock` remplace le temps hôte
   des opérations du capteur par `cycles / f`, où les cycles viennent de
   `calibration.toml`. La passerelle garde son temps mesuré.
4. **Protection des données (P3, `record.py`).** Chaque mesure devient
   `ctr(8) || Ascon(K_up, nonce = 0^64||ctr, ad = PID||ctr, m)`, soit
   24 octets de surcoût. L'horodatage est inclus dans `m`. Le récepteur
   rejette tout compteur déjà vu. Il ne met à jour son état qu'après une
   authentification réussie.
5. **Mise à jour de clé (P4).** Tous les `N_rk = 65536` messages,
   `K ← KMAC256(K, "ratchet")`. Le protocole P2 complet est rejoué toutes
   les 24 h.
6. **Réseau (`netem.py`).** Un message de n octets est découpé en paquets
   de 244 octets. Chaque paquet prend `(taille + en-tête)·8/débit`, plus le
   délai et la gigue. Un paquet perdu est retransmis après un aller-retour.
   Le générateur aléatoire est initialisé par la graine, donc chaque
   exécution est reproductible.
7. **Système (`sim/system.py`).**
   * *RPM* : 3 capteurs (SpO2 à 1 Hz, ECG à 125 Hz envoyé chaque seconde,
     température chaque minute). Chaque mesure est chiffrée, transmise en
     BLE, déchiffrée par la passerelle, relayée en Wi-Fi/TLS vers le
     jumeau, qui déclenche une alarme si SpO2 < 90 %. La simulation mesure
     la latence capteur → jumeau.
   * *Hôpital* : N appareils (10 à 200) rejoignent le réseau dans une fenêtre
     de 60 s, puis envoient des événements (loi exponentielle). Une boucle
     d'événements (`EventLoop`) et une passerelle à un cœur, premier arrivé
     premier servi (`Gateway`), donnent le temps d'attente, l'utilisation du
     processeur et le p95 de l'établissement de clé.
8. **Jumeau (`twin.py`).** Il met à jour l'état du patient, applique la règle
   d'alarme et archive en AES-256-GCM avec une signature SLH-DSA-SHAKE-256s
   (P5, conservation à long terme).

---

## 8. Correspondance avec le chapitre 7

| Tableau / figure du chapitre 7 | Fichier |
|---|---|
| Coût des primitives sur le capteur (cycles, ms, pile, code) | `e1_sensor.csv` + `e1_level1.csv` |
| Coût des primitives sur la passerelle | `e1_gateway.csv` |
| Tailles des objets cryptographiques | `e1_sizes.csv` |
| Coût de chaque phase P1–P5 | `e2_summary.csv` |
| Taille et durée de l'établissement de clé par configuration | `e2_handshake_bytes.png`, `e2_handshake_total_ms.png` |
| Variante A contre B (temps, octets, paquets, énergie) | `e3_variants.csv`, `e3_handshake_energy_mj.png` |
| Latence d'alarme (médiane, p95) | `e4_e5_rpm_summary.csv`, `e4_alarm_latency_p95.png` |
| Énergie et octets par jour | `e4_e5_rpm_summary.csv`, `e5_*.png` |
| Passage à l'échelle de la passerelle | `e6_hospital_summary.csv`, `e6_*.png` |
| Synthèse des deux scénarios | `e7_summary.csv` |

Valeurs à rapporter : la **moyenne ± IC 95 %** (colonnes `_mean`, `_ci95`)
sur 30 exécutions.

---

## 9. Limites à mentionner dans le mémoire (validité)

* QEMU n'est pas précis au cycle près. Les cycles viennent donc de mesures
  matérielles publiées (pqm4), et QEMU sert seulement à la pile, à la taille
  de code et à la validation fonctionnelle.
* pqm4 mesure à 24 MHz, alors que la cible est 168 MHz (états d'attente de
  la flash non modélisés).
* Les temps de la passerelle dépendent de votre PC. Indiquez son processeur
  (il figure dans `MANIFEST.txt`).
* Ascon est en Python pur : son temps *hôte* n'est pas représentatif, mais
  il n'est jamais utilisé pour le capteur (calibré). Côté passerelle, il
  surestime le coût d'Ascon.
* Le réseau est un modèle (pas de pile BLE réelle). Ses paramètres sont
  ceux du tableau « Network profiles ».

---

## 10. En cas de problème

| Symptôme | Solution |
|---|---|
| `ML-KEM-512 is not available` | liboqs et liboqs-python ne sont pas installés ou pas trouvés : section 2.4, vérifier `LD_LIBRARY_PATH` |
| `liboqs-python faces a version mismatch` | les versions de liboqs et de liboqs-python diffèrent : réinstaller avec le même numéro |
| `STOP: no Cortex-M4 cycle count for ...` | remplir la valeur indiquée dans `config/calibration.toml` (section 4) |
| `STOP: energy parameter ... is 0` | remplir `config/energy.toml` |
| `data_source = SYNTHETIC` | copier les fichiers BIDMC (section 5.1) |
| test KAT Ascon « skipped » | copier `LWC_AEAD_KAT_128_128.txt` (section 5.2) |
