# Analiza: podpisy post-kwantowe OpenSSH a HEM i hem-ssh-agent

2026-12-15. Źródło: kod OpenSSH (openssh-portable, master `ce62007` z 2026-12-15, wersja 10.6+), dokumentacja API i kod firmware HEM, kod agenta. Dokument jest analizą: bez kodu i bez zmian w repozytoriach.

## Wniosek

Da się. HEM ma wszystkie potrzebne prymitywy, a firmware nie wymaga zmian. OpenSSH ma dwa hybrydowe typy kluczy:

| Typ | Status w OpenSSH |
|---|---|
| `ssh-mldsa44-ed25519` | Na domyślnej liście od 10.6. |
| `ssh-mldsa87-p384` | Dodany 5 grudnia 2026, na domyślną listę trafił 7 grudnia. Jest tylko w masterze, bez wydania. |

Oba składają się z **dwóch niezależnych kluczy**, które podpisują ten sam krótki skrót. Agent może więc trzymać w HEM parę kluczy (ML-DSA i Ed25519 albo ML-DSA i ECDSA P-384) i składać z niej jeden klucz SSH. Każde podpisanie to dwa wywołania HEM.

Główna przeszkoda jest po stronie agenta. Biblioteka Rust `ssh-key` 0.6 (przez `ssh-agent-lib` 0.6) nie przyjmuje nazwy algorytmu bez `@`, a nazwy od OpenSSH 10.6 go nie mają. Bez obejścia agent nie odczyta nawet prośby o podpis dla takiego klucza.

Wymiana kluczy (`mlkem768x25519-sha256`, domyślna od OpenSSH 10.0) dzieje się w ssh i sshd. Agent i HEM nie biorą w niej udziału i nie mają tam nic do dodania.

## Co ma OpenSSH (z kodu)

- Pliki: `ssh-mldsa-eddsa.c` i `ssh-mldsa-ecdsa.c`. Oba implementują `draft-ietf-sshm-composite-sigs-01`, z kombinatorem z `draft-ietf-lamps-pq-composite-sigs-18`.
- Domyślne listy w `myproposal.h` (`KEX_DEFAULT_PK_ALG`, czyli klucze hosta i użytkownika) mają oba typy **na początku**, także certyfikaty `-cert`. Są też na liście algorytmów CA (`SSH_ALLOWED_CA_SIGALGS`).
- `ssh-keygen -t mldsa44-ed25519 | mldsa87-p384`. Domyślne pliki to `~/.ssh/id_mldsa44_ed25519` i `id_mldsa87_p384`. `ssh-add` i ssh-agent obsługują je jak każdy inny typ.
- `sshsig` (podpisywanie commitów git kluczem SSH) też ma te typy w testach.
- Kompilacja zależy od `USE_MLDSA`, które jest włączone, gdy kompilator obsługuje C99 (VLA). Typowe buildy (macOS, Linux) je mają.
- Historia nazw:
  - 10.4 i 10.5: `ssh-mldsa44-ed25519@openssh.com`, wyłączony domyślnie.
  - 10.6: `ssh-mldsa44-ed25519`, bez sufiksu. Klucze z nazwą eksperymentalną trzeba wygenerować od nowa.
  - Format był już raz zmieniony i draft wciąż jest draftem.

## Format: ssh-mldsa44-ed25519

| Element | Zawartość |
|---|---|
| Klucz publiczny | `string "ssh-mldsa44-ed25519"`, `string (mldsa44_pk[1312] ‖ ed25519_pk[32])`: 1344 B w jednym stringu, ML-DSA pierwszy |
| Podpis | `string "ssh-mldsa44-ed25519"`, `string (mldsa44_sig[2420] ‖ ed25519_sig[64])`: 2484 B, bez wewnętrznych długości |
| Klucz prywatny w OpenSSH | dwa ziarna po 32 B: `mldsa_seed ‖ ed25519_seed`. Klucze są niezależne |

Co jest podpisywane (`ssh_mldsa_composite_m_prime`):

```
M' = "CompositeAlgorithmSignatures2025"   (32 B, prefiks)
   ‖ "COMPSIG-MLDSA44-Ed25519-SHA512"     (30 B, etykieta)
   ‖ 0x00                                 (długość ctx; w SSH ctx jest pusty)
   ‖ SHA-512(M)                           (64 B, M = dane do podpisu od ssh)
```

Razem 127 B.

- ML-DSA-44: **pure ML-DSA** na `M'` z kontekstem FIPS 204 `ctx = "COMPSIG-MLDSA44-Ed25519-SHA512"` (30 B). Podpis losowy (hedged). Weryfikacji to nie dotyczy.
- Ed25519: zwykły Ed25519 na `M'`.
- Weryfikacja sprawdza oba podpisy, więc oba muszą się zgadzać.

## Format: ssh-mldsa87-p384

| Element | Zawartość |
|---|---|
| Klucz publiczny | `string "ssh-mldsa87-p384"`, `string (mldsa87_pk[2592] ‖ string(punkt EC P-384, nieskompresowany, 97 B))` |
| Podpis | `string "ssh-mldsa87-p384"`, `string (mldsa87_sig[4627] ‖ mpint r ‖ mpint s)` |

- `M'` jest jak wyżej, z etykietą `"COMPSIG-MLDSA87-ECDSA-P384-SHA512"` (33 B), razem 130 B.
- ML-DSA-87: pure, `ctx` = ta etykieta.
- ECDSA P-384: SHA-384 z `M'`.

## Jak to pasuje do HEM

| Potrzeba | HEM | Ocena |
|---|---|---|
| Klucze ML-DSA-44 / ML-DSA-87 | `keymgmt/create` typ `MLDSA44` / `MLDSA87`. `get` zwraca surowy klucz publiczny 1312 / 2592 B | gotowe |
| Ed25519 | już używany przez agenta | gotowe |
| ECDSA P-384 | typ `SECP384R1`, `exdsa/sign` z `SHA384WithECDSA` | gotowe; klucz publiczny HEM podaje **skompresowany** (49 B), więc agent musi go rozpakować do 97 B; podpis HEM to surowe `r‖s` (DEV-484), agent zamienia go na dwa `mpint` |
| ML-DSA pure z `ctx` | `pqc/mldsa/sign`: `ctx` 1..255 B, `msg` do 2048 B | gotowe: `M'` ma 127 / 130 B, etykieta 30 / 33 B. Tryby `ML-DSA-mu` i `HashML-DSA` nie są potrzebne |
| Uprawnienia | `keymgmt:use:<KID>` na każdy klucz, token do 8 scope | jeden klucz hybrydowy to dwa KID-y, więc najwyżej 4 takie klucze na token (albo mniej, gdy są też zwykłe Ed25519) |
| Zatwierdzenie telefonem | jeden token obejmuje oba KID-y | jedno zatwierdzenie na oba podpisy |
| Symulator (hem-playground) | ma ML-DSA (`server/sim/mldsa-ext.mjs`) | do testów bez urządzenia |

Czas: podpis ML-DSA na mikrokontrolerze HEM trwa dłużej niż Ed25519. Nie mierzyłem tego. Trzeba to sprawdzić na PPA, zanim obiecamy, że logowanie będzie tak samo szybkie.

## Co trzeba zmienić w agencie

1. **Biblioteka `ssh-key` 0.6.** `Algorithm::Other` i `KeyData::Other` istnieją, ale `AlgorithmName::new` wymaga formatu `nazwa@domena` (`split_algorithm_id`). Dlatego `ssh-mldsa44-ed25519` jest odrzucany już przy dekodowaniu, zarówno listy kluczy, jak i prośby o podpis. Możliwości:
   - poprawka w `ssh-key` (upstream albo fork) dopuszczająca nazwy bez `@`, zgodnie z RFC 4251 i nazwami IETF;
   - sprawdzić, czy nowsze `ssh-key` 0.7 lub `ssh-agent-lib` już to mają (nie sprawdzone);
   - własne kodowanie tych dwóch komunikatów (lista, podpis) w agencie, poza `ssh-agent-lib`.
2. **`hem-sdk-rust` nie ma `pqc/mldsa/sign`.** Trzeba je dodać, tak jak ma hem-sdk-js. `exdsa_sign` jest.
3. **Model klucza w agencie.** Dziś klucz SSH to jeden KID typu Ed25519. Hybryda to para KID-ów:
   - Wybór pary trzeba zapisać w `chosen.toml` i `config.toml`.
   - Okno (Keys..., New SSH key) musi tworzyć i pokazywać parę jako jeden klucz.
   - Etykieta `ETSSSH:` musi wiązać oba klucze.
4. **Kopiowanie klucza publicznego, git signer i `authorized_keys`.** Linia ma około 1,8 kB w base64 dla 44 i około 3,6 kB dla 87. Działa, ale to długa linia.
5. **Kolejność kluczy.** ssh próbuje klucze w kolejności, w jakiej poda je agent. Serwer bez obsługi hybryd odrzuci taki klucz i przejdzie do następnego. Przy limicie prób (`MaxAuthTries`) kolejność ma znaczenie.

## Ograniczenia i ryzyka

- **Zgodność:** działa tylko wtedy, gdy klient i serwer mają OpenSSH 10.6 lub nowszy. Nie sprawdziłem, czy GitHub, GitLab albo inne serwisy przyjmują te klucze. Do tego czasu obok musi zostać zwykły Ed25519.
- **Draft:** format zmienił się już raz (nazwa w 10.6) i może się zmienić znowu. `ssh-mldsa87-p384` nie ma jeszcze wydania.
- **Limit tokenu:** 8 scope, czyli najwyżej 4 klucze hybrydowe na raz.
- **Bezpieczeństwo:** hybryda chroni podpis, dopóki choć jeden ze składników jest bezpieczny. Klucz Ed25519 w parze nie może być używany nigdzie indziej: draft zabrania ponownego użycia materiału klucza. Dlatego para musi mieć **nowy** klucz Ed25519, nie istniejący klucz SSH.

## Proponowana kolejność

1. Na symulatorze z OpenSSH 10.6: ręcznie sprawdzić, że dwa podpisy HEM złożone w `ssh-mldsa44-ed25519` przechodzą weryfikację. Wektory testowe są w `regress/unittests/crypto/test_mldsa_eddsa.c`.
2. Rozwiązać przeszkodę `ssh-key` (punkt 1 wyżej).
3. Dodać `mldsa_sign` do `hem-sdk-rust` (i Go, jeśli okno ma tworzyć pary).
4. Agent: para KID-ów jako jeden klucz, najpierw tylko `ssh-mldsa44-ed25519`.
5. Okno: tworzenie i wybór pary.
6. `ssh-mldsa87-p384` dopiero wtedy, gdy wejdzie do wydania OpenSSH.

## Prototyp (2026-12-16)

Zbudowany i sprawdzony na tym Macu (OpenSSH 10.5p1, nazwa eksperymentalna
`ssh-mldsa44-ed25519@openssh.com`, format taki sam jak w 10.6 - zmieniła się
tylko nazwa, commit OpenSSH 27eaaf0 z 2026-09-02):

- `hem-sdk-rust`: `mldsa_sign` / `mldsa_verify` (jak hem-sdk-js).
- Agent (`src/composite.rs`): `[[key]]` z `kid` (MLDSA44) i `kid2` (nowy
  ED25519), `hem-ssh-agent pubkey --kid .. --kid2 ..` wypisuje linię klucza.
  Podpis: M' liczy agent, HEM podpisuje M' dwa razy (ML-DSA-44 z `ctx` =
  etykieta, Ed25519), agent skleja. Token: dwa scope `keymgmt:use`.
- Test `composite_key_signs` (symulator): oba podpisy weryfikują niezależne
  biblioteki (RustCrypto `ml-dsa`, `ed25519-dalek`) tak, jak robi to OpenSSH.
- OpenSSH od początku do końca: prywatny sshd 10.5 na 127.0.0.1:22222 z
  `PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519@openssh.com` - "Accepted
  publickey ... MLDSA44-ED25519", logowanie ~0,4 s z symulatorem (token w
  pamięci), wymiana kluczy `mlkem768x25519-sha256`. `ssh-keygen -Y sign` /
  `-Y verify` (podpis git) też przechodzi.

Gałąź `pqc-ssh-key-07` (decyzja do podjęcia): `ssh-agent-lib` z gita (main
5553eaa, 2026-12-14, bez wydania) i `ssh-key` 0.7 z feature `mldsa`, które zna
`ssh-mldsa44-ed25519` z 10.6 (`KeyData::MlDsa44Ed25519`) i ma własny weryfikator
hybrydy, testowany na wektorach z OpenSSH. Agent podaje klucz pod obiema
nazwami (OpenSSH pomija typy, których nie zna - authfd.c), podpis niesie nazwę,
o którą pytał klient. Sprawdzone: weryfikator `ssh-key` przyjmuje podpis z HEM
(test na żywo), OpenSSH 10.5 widzi jeden klucz, loguje się i podpisuje git.
Klienta i serwera 10.6 nie uruchomiłem (budowa OpenSSH ze źródeł zablokowana
w tej sesji). `rust-version` 1.88 (wymóg `ssh-agent-lib` main).

Nie zrobione: okno (tworzenie i wybór pary; Copy dla takiego klucza jest
ukryty), pomiar na PPA, test z OpenSSH 10.6.

## Do potwierdzenia

- Czas podpisu ML-DSA-44 i ML-DSA-87 na PPA i EPA.
- Obsługa w GitHub i GitLab.
- Czy nowsze `ssh-key` lub `ssh-agent-lib` przyjmują nazwy algorytmów bez `@`.
- Czy ssh-agent z OpenSSH 10.6 przekazuje prośby o podpis dla tych typów bez dodatkowych flag. Kod wskazuje, że tak; nie testowałem.
