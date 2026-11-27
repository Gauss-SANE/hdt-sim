# Niveau 1 : primitives PQC sur Cortex-M4 émulé (pqm4 + QEMU)

Objectif (contribution C2) : exécuter les implémentations Cortex-M4 de
ML-KEM et ML-DSA de **pqm4** sur une carte Cortex-M4 **émulée** par QEMU
(`mps2-an386`), afin de :

1. vérifier qu'elles fonctionnent (tests de pqm4) ;
2. mesurer la **pile** et la **taille du code** ;
3. **valider** l'émulation : comparer pile et taille aux valeurs publiées
   par pqm4, mesurées sur une vraie carte STM32F407.

Les **cycles** ne viennent pas de QEMU. QEMU n'est pas précis au cycle près :
le compteur qu'il expose ne reflète pas le pipeline ni la mémoire du vrai
Cortex-M4. On utilise donc les cycles matériels publiés (`tools/import_pqm4.py
cycles`, voir le README principal, section 4.1). C'est le sens exact de
la formulation de C2 : « sur plateformes émulées … validés par les
résultats matériels publiés ».

> Les commandes ci-dessous suivent le README de pqm4. Si votre version de
> pqm4 diffère, la référence est **son** README (section *Supported
> platforms* / *qemu*).

## 1. Outils

```bash
sudo apt install -y gcc-arm-none-eabi qemu-system-arm python3-serial
arm-none-eabi-gcc --version
qemu-system-arm --version
```

## 2. Récupérer pqm4

```bash
cd ~
git clone --recursive https://github.com/mupq/pqm4.git
cd pqm4
git log -1 --format=%h        # notez ce commit pour le mémoire
```

## 3. Tests et mesures dans QEMU

```bash
# compiler et exécuter les tests (fonctionnement) des schémas utilisés
python3 test.py --platform mps2-an386 ml-kem-512 ml-kem-768 ml-dsa-44 ml-dsa-65

# mesures de pile et de taille (et cycles QEMU, NON utilisés)
python3 benchmarks.py --platform mps2-an386 ml-kem-512 ml-kem-768 ml-dsa-44 ml-dsa-65

# convertir les mesures au format Markdown de benchmarks.md
python3 convert_benchmarks.py md > ~/hdt-sim/level1/qemu_benchmarks.md
```

Pour un seul binaire, à la main :

```bash
make -j4 PLATFORM=mps2-an386 IMPLEMENTATION_PATH=crypto_kem/ml-kem-512/m4fspeed
qemu-system-arm -M mps2-an386 -nographic -semihosting \
    -kernel elf/crypto_kem_ml-kem-512_m4fspeed_test.elf
```

## 4. Importer et comparer

```bash
cd ~/hdt-sim
# valeurs publiées (vraie carte)
python tools/import_pqm4.py level1 ~/pqm4/benchmarks.md --source "pqm4 published (STM32F407)"
# vos mesures QEMU, ajoutées au même fichier
python tools/import_pqm4.py level1 level1/qemu_benchmarks.md --source "QEMU mps2-an386" --append
```

Le fichier `level1/results.csv` contient alors, pour chaque schéma et chaque
implémentation, la pile et la taille du code des deux sources. E1 le copie
dans `results/calibrated/e1_level1.csv`. Dans le chapitre 7, un tableau
« publié contre émulé » montre l'écart, qui devrait être nul ou très faible
pour la taille du code et faible pour la pile. C'est la **validation** de
l'émulation.

## 5. Ce qu'il faut citer

* le commit de pqm4, la version de `arm-none-eabi-gcc` et celle de QEMU ;
* l'implémentation retenue : `m4fspeed` pour ML-KEM, `m4f` pour ML-DSA ;
* la fréquence de mesure de pqm4 (24 MHz) et la fréquence cible du mémoire
  (168 MHz).
