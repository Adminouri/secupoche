# 🛡️ SecuPoche (iOS)

Application **100% locale sur votre iPhone** pour :
- Recevoir des **notifications de sécurité** (failles critiques, failles attaquées, CERT-FR, NVD/CVE, flux RSS personnalisés) et **alertes Salesforce** (Salesforce Trust en direct + failles Salesforce) expliquées en **français simple**.
- Utiliser une **boîte à outils Admin Système & Analyste Cybersécurité** directement sur votre téléphone.
- Consulter des **guides d'urgence et fiches pratiques 100% hors-ligne**.

---

## 📱 Comment installer et lancer SecuPoche sur votre iPhone

### ⭐ Option A : Icône directe sur l'écran d'accueil iPhone (24h/24, même PC éteint)
1. Sur GitHub (`https://github.com/Adminouri/secupoche`) :
   - **Settings → General → Danger Zone → Change visibility** → passez le dépôt en **Public** (nécessaire pour GitHub Pages gratuit).
   - **Settings → Pages → Build and deployment → Source** → choisissez **GitHub Actions**.
2. Attendez ~1 minute (le workflow **Deploy SecuPoche iPhone PWA** déploie l'app et actualise automatiquement les 5 sources toutes les 2 heures).
3. Sur votre **iPhone**, ouvrez **`https://adminouri.github.io/secupoche/`** dans **Safari**.
4. Touchez **Partager** (carré avec flèche vers le haut) → **« Sur l'écran d'accueil »** → **Ajouter**.
5. L'icône **SecuPoche** est maintenant sur votre iPhone, plein écran, utilisable même hors-ligne et sans jamais allumer votre ordinateur !

---

### Option B : Avec votre ordinateur — avec **Expo Go**
1. Sur votre **iPhone**, installez l'application gratuite **Expo Go** depuis l'App Store.
2. Sur votre ordinateur (Windows, Mac ou Linux), ouvrez un terminal dans le dossier `secupoche` et lancez :
   ```bash
   npm install
   npx expo start --tunnel
   ```
3. Scannez le **QR Code** affiché avec l'appareil photo de votre iPhone.
4. L'application **SecuPoche** s'ouvre directement sur votre iPhone !
5. Allez dans **Réglages** → appuyez sur **Envoyer une notification de test** pour autoriser les notifications iOS.

---

### Option 2 : Application iPhone autonome (sans Expo Go, sans Mac) — avec **EAS Build**
Pour installer SecuPoche comme une vraie icône indépendante sur votre iPhone (avec actualisation en arrière-plan iOS complète) :
1. Créez un compte gratuit sur [expo.dev](https://expo.dev).
2. Lancez :
   ```bash
   npm install -g eas-cli
   eas login
   eas build --platform ios --profile preview
   ```
3. Suivez les instructions (compte Apple Developer requis pour installation directe sur iPhone) puis installez l'application depuis le lien généré sur votre iPhone.

---

### Option 3 : Avec un Mac et **Xcode** (installation directe par câble USB)
```bash
npm install
npx expo prebuild --platform ios
npx expo run:ios --device
```

---

## ✨ Ce qui est inclus dans l'application

1. **Onglet Alertes (Veille Sécurité & Salesforce)**
   - **CISA KEV** : failles activement attaquées par des pirates.
   - **Salesforce Trust** : incidents et pannes Salesforce en direct.
   - **Salesforce Sécurité** : failles touchant Salesforce, MuleSoft, Tableau, Apex, OAuth.
   - **CERT-FR / ANSSI** : alertes et avis officiels en français.
   - **NVD / NIST CVE** : nouvelles failles mondiales.
   - **Flux RSS personnalisés** : ajoutez vos propres sites dans *Réglages*.
   - Chaque alerte affiche un encadré **"En clair"** + **"Quoi faire maintenant ?"**, avec les détails techniques masqués par défaut.

2. **Onglet Outils (Admin Système & Analyste Cyber)**
   - Calculateur Réseau (CIDR / sous-réseau)
   - Vérificateur DNS & Sécurité Email (SPF / DMARC)
   - Audit En-têtes Sécurité d'un site Web (note /100)
   - Générateur de mots de passe forts / phrases simples + calculateur `chmod`
   - Calculateur de gravité CVSS 3.1 avec questions simples en français
   - Décodeur Base64, URL, Hexadécimal et Inspecteur JWT hors-ligne
   - Calculateur d'empreintes Hash (MD5, SHA-1, SHA-256) 100% hors-ligne
   - Extracteur & Nettoyeur (Defang/Refang) d'IOC (IP, URL, emails, hash, CVE)
   - Vérification Réputation OSINT (gratuit via RDAP/ipwho.is + clés optionnelles VirusTotal, AbuseIPDB, Shodan enregistrées dans le Trousseau chiffré iOS)

3. **Onglet Guides (100% Hors-Ligne)**
   - 4 checklists interactives d'urgence (Phishing, Compte compromis, Ransomware, Faille critique)
   - Fiches commandes prêtes à copier : Audit Sécurité Salesforce, Linux SysAdmin, Windows/PowerShell
   - Mini-glossaire Cybersécurité en mots simples

4. **Onglet Réglages**
   - Notifications locales iPhone + bouton de test
   - Filtre de gravité, alertes automatiques Salesforce & CISA KEV, mots-clés surveillés
   - Gestion des sources & flux RSS personnalisés
   - Stockage local sécurisé (Trousseau iOS) des clés API OSINT

---

## 🧪 Tests et vérification
```bash
npm run typecheck
npm test
```
