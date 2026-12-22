# Accuracy of Shorline

Samples drawn with the seed `shorline-accuracy-2026-12-11`.

## Projects

| Project | Role | Commit |
| --- | --- | --- |
| keycloak | known | `c41e335a8ef722a0842e8ce2a9c91b62190f4bd5` |
| web3j | known | `d6b9b5be8a03e7c886c092c08e90f9d8145387b1` |
| jjwt | known | `fb71496164c71442d08adec4571d9616ed5e1b8d` |
| spring-security | first | `2d74e6b24b7fd0423faf2fd76afa28cf160ab8a6` |
| kafka | first | `81ba12e292861337d447c9b6d2c194d8dbd4bab9` |
| mina-sshd | first | `19b0977d48f964a08aab8116298d24b717ad02fa` |
| cxf | first | `3499cbccbc54a5a57f4a11126013b46d2981cf38` |
| pdfbox | first | `ab1dc7e7654a746ba69231c91070eecb54f663b2` |
| wildfly-elytron | first | `3b5933c1faaaa955410f405c0f8c0e65f002002f` |
| jenkins | held-back | `cb10ba3334de1cdca205e932700826303db2ee5a` |
| netty | held-back | `77be586a4e3f50f0bc3ad037e7eef3d24d4e893d` |
| nifi | held-back | `bcefa7f0e8397de33fa4cf47523d35965501c063` |
| tomcat | reserve | `cb2a2056543c4122ae99a1557e5d368f611744d3` |
| cas | first | `a377ab699f8ee6f3267f10df7d9ed3a09e61e209` |

## Precision of calls that alert, outside test code

| Projects | Build | Checked | Correct | Precision | 95% interval |
| --- | --- | ---: | ---: | ---: | --- |
| known projects | 0.1.0-rc.2 | 38 | 38 | 100.0% | 90.8% to 100.0% |
| first projects | 0.1.0-rc.2 | 47 | 47 | 100.0% | 92.4% to 100.0% |
| all new projects | 0.1.0-rc.2 | 47 | 47 | 100.0% | 92.4% to 100.0% |
| keycloak | 0.1.0-rc.2 | 33 | 33 | 100.0% | - |
| web3j | 0.1.0-rc.2 | 3 | 3 | - | - |
| jjwt | 0.1.0-rc.2 | 2 | 2 | - | - |
| spring-security | 0.1.0-rc.2 | 9 | 9 | - | - |
| kafka | 0.1.0-rc.2 | 2 | 2 | - | - |
| mina-sshd | 0.1.0-rc.2 | 2 | 2 | - | - |
| cxf | 0.1.0-rc.2 | 10 | 10 | - | - |
| pdfbox | 0.1.0-rc.2 | 2 | 2 | - | - |
| wildfly-elytron | 0.1.0-rc.2 | 22 | 22 | 100.0% | - |
| known projects | 0.1.0-rc.3 | 49 | 49 | 100.0% | 92.7% to 100.0% |
| first projects | 0.1.0-rc.3 | 49 | 49 | 100.0% | 92.7% to 100.0% |
| held-back projects | 0.1.0-rc.3 | 32 | 32 | 100.0% | 89.3% to 100.0% |
| all new projects | 0.1.0-rc.3 | 81 | 81 | 100.0% | 95.5% to 100.0% |
| keycloak | 0.1.0-rc.3 | 44 | 44 | 100.0% | - |
| web3j | 0.1.0-rc.3 | 3 | 3 | - | - |
| jjwt | 0.1.0-rc.3 | 2 | 2 | - | - |
| spring-security | 0.1.0-rc.3 | 9 | 9 | - | - |
| kafka | 0.1.0-rc.3 | 2 | 2 | - | - |
| mina-sshd | 0.1.0-rc.3 | 2 | 2 | - | - |
| cxf | 0.1.0-rc.3 | 10 | 10 | - | - |
| pdfbox | 0.1.0-rc.3 | 2 | 2 | - | - |
| wildfly-elytron | 0.1.0-rc.3 | 24 | 24 | 100.0% | - |
| jenkins | 0.1.0-rc.3 | 16 | 16 | - | - |
| netty | 0.1.0-rc.3 | 5 | 5 | - | - |
| nifi | 0.1.0-rc.3 | 11 | 11 | - | - |
| known projects | 0.1.0-rc.5 | 55 | 55 | 100.0% | 93.5% to 100.0% |
| first projects | 0.1.0-rc.5 | 67 | 67 | 100.0% | 94.6% to 100.0% |
| held-back projects | 0.1.0-rc.5 | 36 | 36 | 100.0% | 90.4% to 100.0% |
| reserve projects | 0.1.0-rc.5 | 6 | 6 | - | - |
| all new projects | 0.1.0-rc.5 | 109 | 109 | 100.0% | 96.6% to 100.0% |
| keycloak | 0.1.0-rc.5 | 50 | 50 | 100.0% | - |
| web3j | 0.1.0-rc.5 | 3 | 3 | - | - |
| jjwt | 0.1.0-rc.5 | 2 | 2 | - | - |
| spring-security | 0.1.0-rc.5 | 9 | 9 | - | - |
| kafka | 0.1.0-rc.5 | 4 | 4 | - | - |
| mina-sshd | 0.1.0-rc.5 | 2 | 2 | - | - |
| cxf | 0.1.0-rc.5 | 11 | 11 | - | - |
| pdfbox | 0.1.0-rc.5 | 2 | 2 | - | - |
| wildfly-elytron | 0.1.0-rc.5 | 31 | 31 | 100.0% | - |
| jenkins | 0.1.0-rc.5 | 16 | 16 | - | - |
| netty | 0.1.0-rc.5 | 9 | 9 | - | - |
| nifi | 0.1.0-rc.5 | 11 | 11 | - | - |
| tomcat | 0.1.0-rc.5 | 6 | 6 | - | - |
| cas | 0.1.0-rc.5 | 8 | 8 | - | - |
| known projects | 0.2.0-rc.1 | 55 | 55 | 100.0% | 93.5% to 100.0% |
| first projects | 0.2.0-rc.1 | 67 | 67 | 100.0% | 94.6% to 100.0% |
| held-back projects | 0.2.0-rc.1 | 36 | 36 | 100.0% | 90.4% to 100.0% |
| reserve projects | 0.2.0-rc.1 | 6 | 6 | - | - |
| all new projects | 0.2.0-rc.1 | 109 | 109 | 100.0% | 96.6% to 100.0% |
| keycloak | 0.2.0-rc.1 | 50 | 50 | 100.0% | - |
| web3j | 0.2.0-rc.1 | 3 | 3 | - | - |
| jjwt | 0.2.0-rc.1 | 2 | 2 | - | - |
| spring-security | 0.2.0-rc.1 | 9 | 9 | - | - |
| kafka | 0.2.0-rc.1 | 4 | 4 | - | - |
| mina-sshd | 0.2.0-rc.1 | 2 | 2 | - | - |
| cxf | 0.2.0-rc.1 | 11 | 11 | - | - |
| pdfbox | 0.2.0-rc.1 | 2 | 2 | - | - |
| wildfly-elytron | 0.2.0-rc.1 | 31 | 31 | 100.0% | - |
| jenkins | 0.2.0-rc.1 | 16 | 16 | - | - |
| netty | 0.2.0-rc.1 | 9 | 9 | - | - |
| nifi | 0.2.0-rc.1 | 11 | 11 | - | - |
| tomcat | 0.2.0-rc.1 | 6 | 6 | - | - |
| cas | 0.2.0-rc.1 | 8 | 8 | - | - |

## Precision of calls that alert, in test code

| Projects | Build | Checked | Correct | Precision | 95% interval |
| --- | --- | ---: | ---: | ---: | --- |
| known projects | 0.1.0-rc.2 | 15 | 15 | - | - |
| first projects | 0.1.0-rc.2 | 70 | 70 | 100.0% | 94.8% to 100.0% |
| all new projects | 0.1.0-rc.2 | 70 | 70 | 100.0% | 94.8% to 100.0% |
| keycloak | 0.1.0-rc.2 | 15 | 15 | - | - |
| spring-security | 0.1.0-rc.2 | 15 | 15 | - | - |
| kafka | 0.1.0-rc.2 | 7 | 7 | - | - |
| mina-sshd | 0.1.0-rc.2 | 15 | 15 | - | - |
| cxf | 0.1.0-rc.2 | 9 | 9 | - | - |
| pdfbox | 0.1.0-rc.2 | 9 | 9 | - | - |
| wildfly-elytron | 0.1.0-rc.2 | 15 | 15 | - | - |
| known projects | 0.1.0-rc.3 | 15 | 15 | - | - |
| first projects | 0.1.0-rc.3 | 71 | 71 | 100.0% | 94.9% to 100.0% |
| held-back projects | 0.1.0-rc.3 | 31 | 31 | 100.0% | 89.0% to 100.0% |
| all new projects | 0.1.0-rc.3 | 102 | 102 | 100.0% | 96.4% to 100.0% |
| keycloak | 0.1.0-rc.3 | 15 | 15 | - | - |
| spring-security | 0.1.0-rc.3 | 15 | 15 | - | - |
| kafka | 0.1.0-rc.3 | 8 | 8 | - | - |
| mina-sshd | 0.1.0-rc.3 | 15 | 15 | - | - |
| cxf | 0.1.0-rc.3 | 9 | 9 | - | - |
| pdfbox | 0.1.0-rc.3 | 9 | 9 | - | - |
| wildfly-elytron | 0.1.0-rc.3 | 15 | 15 | - | - |
| jenkins | 0.1.0-rc.3 | 2 | 2 | - | - |
| netty | 0.1.0-rc.3 | 14 | 14 | - | - |
| nifi | 0.1.0-rc.3 | 15 | 15 | - | - |
| known projects | 0.1.0-rc.5 | 15 | 15 | - | - |
| first projects | 0.1.0-rc.5 | 82 | 82 | 100.0% | 95.5% to 100.0% |
| held-back projects | 0.1.0-rc.5 | 31 | 31 | 100.0% | 89.0% to 100.0% |
| reserve projects | 0.1.0-rc.5 | 6 | 6 | - | - |
| all new projects | 0.1.0-rc.5 | 119 | 119 | 100.0% | 96.9% to 100.0% |
| keycloak | 0.1.0-rc.5 | 15 | 15 | - | - |
| spring-security | 0.1.0-rc.5 | 15 | 15 | - | - |
| kafka | 0.1.0-rc.5 | 8 | 8 | - | - |
| mina-sshd | 0.1.0-rc.5 | 15 | 15 | - | - |
| cxf | 0.1.0-rc.5 | 10 | 10 | - | - |
| pdfbox | 0.1.0-rc.5 | 9 | 9 | - | - |
| wildfly-elytron | 0.1.0-rc.5 | 15 | 15 | - | - |
| jenkins | 0.1.0-rc.5 | 2 | 2 | - | - |
| netty | 0.1.0-rc.5 | 14 | 14 | - | - |
| nifi | 0.1.0-rc.5 | 15 | 15 | - | - |
| tomcat | 0.1.0-rc.5 | 6 | 6 | - | - |
| cas | 0.1.0-rc.5 | 10 | 10 | - | - |
| known projects | 0.2.0-rc.1 | 15 | 15 | - | - |
| first projects | 0.2.0-rc.1 | 82 | 82 | 100.0% | 95.5% to 100.0% |
| held-back projects | 0.2.0-rc.1 | 31 | 31 | 100.0% | 89.0% to 100.0% |
| reserve projects | 0.2.0-rc.1 | 6 | 6 | - | - |
| all new projects | 0.2.0-rc.1 | 119 | 119 | 100.0% | 96.9% to 100.0% |
| keycloak | 0.2.0-rc.1 | 15 | 15 | - | - |
| spring-security | 0.2.0-rc.1 | 15 | 15 | - | - |
| kafka | 0.2.0-rc.1 | 8 | 8 | - | - |
| mina-sshd | 0.2.0-rc.1 | 15 | 15 | - | - |
| cxf | 0.2.0-rc.1 | 10 | 10 | - | - |
| pdfbox | 0.2.0-rc.1 | 9 | 9 | - | - |
| wildfly-elytron | 0.2.0-rc.1 | 15 | 15 | - | - |
| jenkins | 0.2.0-rc.1 | 2 | 2 | - | - |
| netty | 0.2.0-rc.1 | 14 | 14 | - | - |
| nifi | 0.2.0-rc.1 | 15 | 15 | - | - |
| tomcat | 0.2.0-rc.1 | 6 | 6 | - | - |
| cas | 0.2.0-rc.1 | 10 | 10 | - | - |

## Precision of calls rated fine, outside test code

| Projects | Build | Checked | Correct | Precision | 95% interval |
| --- | --- | ---: | ---: | ---: | --- |
| known projects | 0.1.0-rc.2 | 22 | 22 | 100.0% | 85.1% to 100.0% |
| first projects | 0.1.0-rc.2 | 48 | 48 | 100.0% | 92.6% to 100.0% |
| all new projects | 0.1.0-rc.2 | 48 | 48 | 100.0% | 92.6% to 100.0% |
| keycloak | 0.1.0-rc.2 | 15 | 15 | - | - |
| web3j | 0.1.0-rc.2 | 7 | 7 | - | - |
| spring-security | 0.1.0-rc.2 | 15 | 15 | - | - |
| kafka | 0.1.0-rc.2 | 3 | 3 | - | - |
| mina-sshd | 0.1.0-rc.2 | 4 | 4 | - | - |
| cxf | 0.1.0-rc.2 | 3 | 3 | - | - |
| pdfbox | 0.1.0-rc.2 | 8 | 8 | - | - |
| wildfly-elytron | 0.1.0-rc.2 | 15 | 15 | - | - |
| known projects | 0.1.0-rc.3 | 22 | 22 | 100.0% | 85.1% to 100.0% |
| first projects | 0.1.0-rc.3 | 48 | 48 | 100.0% | 92.6% to 100.0% |
| held-back projects | 0.1.0-rc.3 | 31 | 31 | 100.0% | 89.0% to 100.0% |
| all new projects | 0.1.0-rc.3 | 79 | 79 | 100.0% | 95.4% to 100.0% |
| keycloak | 0.1.0-rc.3 | 15 | 15 | - | - |
| web3j | 0.1.0-rc.3 | 7 | 7 | - | - |
| spring-security | 0.1.0-rc.3 | 15 | 15 | - | - |
| kafka | 0.1.0-rc.3 | 3 | 3 | - | - |
| mina-sshd | 0.1.0-rc.3 | 4 | 4 | - | - |
| cxf | 0.1.0-rc.3 | 3 | 3 | - | - |
| pdfbox | 0.1.0-rc.3 | 8 | 8 | - | - |
| wildfly-elytron | 0.1.0-rc.3 | 15 | 15 | - | - |
| jenkins | 0.1.0-rc.3 | 15 | 15 | - | - |
| netty | 0.1.0-rc.3 | 3 | 3 | - | - |
| nifi | 0.1.0-rc.3 | 13 | 13 | - | - |
| known projects | 0.1.0-rc.5 | 22 | 22 | 100.0% | 85.1% to 100.0% |
| first projects | 0.1.0-rc.5 | 54 | 54 | 100.0% | 93.4% to 100.0% |
| held-back projects | 0.1.0-rc.5 | 31 | 31 | 100.0% | 89.0% to 100.0% |
| reserve projects | 0.1.0-rc.5 | 3 | 3 | - | - |
| all new projects | 0.1.0-rc.5 | 88 | 88 | 100.0% | 95.8% to 100.0% |
| keycloak | 0.1.0-rc.5 | 15 | 15 | - | - |
| web3j | 0.1.0-rc.5 | 7 | 7 | - | - |
| spring-security | 0.1.0-rc.5 | 15 | 15 | - | - |
| kafka | 0.1.0-rc.5 | 3 | 3 | - | - |
| mina-sshd | 0.1.0-rc.5 | 4 | 4 | - | - |
| cxf | 0.1.0-rc.5 | 3 | 3 | - | - |
| pdfbox | 0.1.0-rc.5 | 8 | 8 | - | - |
| wildfly-elytron | 0.1.0-rc.5 | 15 | 15 | - | - |
| jenkins | 0.1.0-rc.5 | 15 | 15 | - | - |
| netty | 0.1.0-rc.5 | 3 | 3 | - | - |
| nifi | 0.1.0-rc.5 | 13 | 13 | - | - |
| tomcat | 0.1.0-rc.5 | 3 | 3 | - | - |
| cas | 0.1.0-rc.5 | 6 | 6 | - | - |
| known projects | 0.2.0-rc.1 | 23 | 23 | 100.0% | 85.7% to 100.0% |
| first projects | 0.2.0-rc.1 | 55 | 55 | 100.0% | 93.5% to 100.0% |
| held-back projects | 0.2.0-rc.1 | 33 | 33 | 100.0% | 89.6% to 100.0% |
| reserve projects | 0.2.0-rc.1 | 3 | 3 | - | - |
| all new projects | 0.2.0-rc.1 | 91 | 91 | 100.0% | 95.9% to 100.0% |
| keycloak | 0.2.0-rc.1 | 15 | 15 | - | - |
| web3j | 0.2.0-rc.1 | 8 | 8 | - | - |
| spring-security | 0.2.0-rc.1 | 15 | 15 | - | - |
| kafka | 0.2.0-rc.1 | 3 | 3 | - | - |
| mina-sshd | 0.2.0-rc.1 | 5 | 5 | - | - |
| cxf | 0.2.0-rc.1 | 3 | 3 | - | - |
| pdfbox | 0.2.0-rc.1 | 8 | 8 | - | - |
| wildfly-elytron | 0.2.0-rc.1 | 15 | 15 | - | - |
| jenkins | 0.2.0-rc.1 | 15 | 15 | - | - |
| netty | 0.2.0-rc.1 | 3 | 3 | - | - |
| nifi | 0.2.0-rc.1 | 15 | 15 | - | - |
| tomcat | 0.2.0-rc.1 | 3 | 3 | - | - |
| cas | 0.2.0-rc.1 | 6 | 6 | - | - |

## weak-now calls outside test code that the draw did not pick

None.

## New findings outside test code that no other group took

New means that the scan of an earlier build lacks the finding, or marks the alert otherwise as a default. Only a draw given that scan takes any: the table of findings that differ counts those draws, and `changes.tsv` names them.

None drawn.

## Details of the calls checked

| Build | Right | Wrong | Not reported |
| --- | ---: | ---: | ---: |
| 0.1.0-rc.2 | 64 | 0 | 176 |
| 0.1.0-rc.3 | 105 | 0 | 243 |
| 0.1.0-rc.5 | 139 | 0 | 269 |
| 0.2.0-rc.1 | 145 | 0 | 267 |

## Findings that differ from an earlier build

None compared.

## Recall outside test code

Shares are weighted: a file stands for the files of its group that were not read.

| Projects | Build | Files read | Calls listed | Found | Named | Found, covered APIs | Named, covered APIs |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| known projects | 0.1.0-rc.2 | 62 | 86 | 70.2% | 33.6% | 96.9% | 47.2% |
| first projects | 0.1.0-rc.2 | 147 | 163 | 88.8% | 50.2% | 98.5% | 55.7% |
| all new projects | 0.1.0-rc.2 | 147 | 163 | 88.8% | 50.2% | 98.5% | 55.7% |
| keycloak | 0.1.0-rc.2 | 35 | 50 | 68.0% | 36.0% | 97.1% | 51.4% |
| web3j | 0.1.0-rc.2 | 14 | 14 | - | - | - | - |
| jjwt | 0.1.0-rc.2 | 13 | 22 | 81.8% | 9.1% | 100.0% | 11.1% |
| spring-security | 0.1.0-rc.2 | 35 | 32 | 81.2% | 62.5% | 100.0% | 76.9% |
| kafka | 0.1.0-rc.2 | 18 | 16 | - | - | - | - |
| mina-sshd | 0.1.0-rc.2 | 20 | 10 | - | - | - | - |
| cxf | 0.1.0-rc.2 | 24 | 29 | 96.6% | 41.4% | 100.0% | 42.9% |
| pdfbox | 0.1.0-rc.2 | 15 | 15 | - | - | - | - |
| wildfly-elytron | 0.1.0-rc.2 | 35 | 61 | 91.8% | 47.5% | 100.0% | 51.8% |
| known projects | 0.1.0-rc.3 | 62 | 86 | 84.5% | 43.5% | 100.0% | 52.3% |
| first projects | 0.1.0-rc.3 | 147 | 163 | 93.5% | 50.2% | 98.6% | 52.9% |
| held-back projects | 0.1.0-rc.3 | 81 | 96 | 95.5% | 65.2% | 100.0% | 68.3% |
| all new projects | 0.1.0-rc.3 | 228 | 259 | 94.2% | 55.1% | 99.0% | 57.9% |
| keycloak | 0.1.0-rc.3 | 35 | 50 | 84.0% | 48.0% | 100.0% | 57.1% |
| web3j | 0.1.0-rc.3 | 14 | 14 | - | - | - | - |
| jjwt | 0.1.0-rc.3 | 13 | 22 | 90.9% | 9.1% | 100.0% | 10.0% |
| spring-security | 0.1.0-rc.3 | 35 | 32 | 90.6% | 62.5% | 100.0% | 69.0% |
| kafka | 0.1.0-rc.3 | 18 | 16 | - | - | - | - |
| mina-sshd | 0.1.0-rc.3 | 20 | 10 | - | - | - | - |
| cxf | 0.1.0-rc.3 | 24 | 29 | 100.0% | 41.4% | 100.0% | 41.4% |
| pdfbox | 0.1.0-rc.3 | 15 | 15 | - | - | - | - |
| wildfly-elytron | 0.1.0-rc.3 | 35 | 61 | 95.1% | 47.5% | 100.0% | 50.0% |
| jenkins | 0.1.0-rc.3 | 26 | 45 | 97.8% | 77.8% | 100.0% | 79.5% |
| netty | 0.1.0-rc.3 | 20 | 18 | - | - | - | - |
| nifi | 0.1.0-rc.3 | 35 | 33 | 90.9% | 60.6% | 100.0% | 66.7% |
| known projects | 0.1.0-rc.5 | 62 | 86 | 84.5% | 49.7% | 100.0% | 59.7% |
| first projects | 0.1.0-rc.5 | 167 | 182 | 95.3% | 58.7% | 100.0% | 61.5% |
| held-back projects | 0.1.0-rc.5 | 81 | 96 | 95.5% | 67.2% | 100.0% | 70.4% |
| reserve projects | 0.1.0-rc.5 | 18 | 16 | - | - | - | - |
| all new projects | 0.1.0-rc.5 | 266 | 294 | 95.3% | 60.5% | 100.0% | 63.5% |
| keycloak | 0.1.0-rc.5 | 35 | 50 | 84.0% | 56.0% | 100.0% | 66.7% |
| web3j | 0.1.0-rc.5 | 14 | 14 | - | - | - | - |
| jjwt | 0.1.0-rc.5 | 13 | 22 | 90.9% | 9.1% | 100.0% | 10.0% |
| spring-security | 0.1.0-rc.5 | 35 | 32 | 90.6% | 62.5% | 100.0% | 69.0% |
| kafka | 0.1.0-rc.5 | 18 | 16 | - | - | - | - |
| mina-sshd | 0.1.0-rc.5 | 20 | 10 | - | - | - | - |
| cxf | 0.1.0-rc.5 | 24 | 29 | 100.0% | 44.8% | 100.0% | 44.8% |
| pdfbox | 0.1.0-rc.5 | 15 | 15 | - | - | - | - |
| wildfly-elytron | 0.1.0-rc.5 | 35 | 61 | 95.1% | 57.4% | 100.0% | 60.3% |
| jenkins | 0.1.0-rc.5 | 26 | 45 | 97.8% | 77.8% | 100.0% | 79.5% |
| netty | 0.1.0-rc.5 | 20 | 18 | - | - | - | - |
| nifi | 0.1.0-rc.5 | 35 | 33 | 90.9% | 60.6% | 100.0% | 66.7% |
| tomcat | 0.1.0-rc.5 | 18 | 16 | - | - | - | - |
| cas | 0.1.0-rc.5 | 20 | 19 | - | - | - | - |
| known projects | 0.2.0-rc.1 | 62 | 86 | 85.1% | 51.6% | 100.0% | 60.6% |
| first projects | 0.2.0-rc.1 | 167 | 182 | 97.4% | 60.7% | 100.0% | 62.3% |
| held-back projects | 0.2.0-rc.1 | 81 | 96 | 99.0% | 70.7% | 100.0% | 71.4% |
| reserve projects | 0.2.0-rc.1 | 18 | 16 | - | - | - | - |
| all new projects | 0.2.0-rc.1 | 266 | 294 | 97.7% | 62.9% | 100.0% | 64.4% |
| keycloak | 0.2.0-rc.1 | 35 | 50 | 84.0% | 56.0% | 100.0% | 66.7% |
| web3j | 0.2.0-rc.1 | 14 | 14 | - | - | - | - |
| jjwt | 0.2.0-rc.1 | 13 | 22 | 90.9% | 9.1% | 100.0% | 10.0% |
| spring-security | 0.2.0-rc.1 | 35 | 32 | 100.0% | 71.9% | 100.0% | 71.9% |
| kafka | 0.2.0-rc.1 | 18 | 16 | - | - | - | - |
| mina-sshd | 0.2.0-rc.1 | 20 | 10 | - | - | - | - |
| cxf | 0.2.0-rc.1 | 24 | 29 | 100.0% | 44.8% | 100.0% | 44.8% |
| pdfbox | 0.2.0-rc.1 | 15 | 15 | - | - | - | - |
| wildfly-elytron | 0.2.0-rc.1 | 35 | 61 | 95.1% | 57.4% | 100.0% | 60.3% |
| jenkins | 0.2.0-rc.1 | 26 | 45 | 97.8% | 77.8% | 100.0% | 79.5% |
| netty | 0.2.0-rc.1 | 20 | 18 | - | - | - | - |
| nifi | 0.2.0-rc.1 | 35 | 33 | 100.0% | 69.7% | 100.0% | 69.7% |
| tomcat | 0.2.0-rc.1 | 18 | 16 | - | - | - | - |
| cas | 0.2.0-rc.1 | 20 | 19 | - | - | - | - |

| Projects | Build | Found, 95% interval | Named, 95% interval |
| --- | --- | --- | --- |
| known projects | 0.1.0-rc.2 | 52.8% to 87.1% | 19.2% to 48.8% |
| first projects | 0.1.0-rc.2 | 80.8% to 95.1% | 37.2% to 62.8% |
| all new projects | 0.1.0-rc.2 | 81.4% to 95.2% | 38.2% to 62.6% |
| known projects | 0.1.0-rc.3 | 73.8% to 93.8% | 28.1% to 59.4% |
| first projects | 0.1.0-rc.3 | 88.4% to 97.7% | 37.2% to 62.8% |
| held-back projects | 0.1.0-rc.3 | 90.1% to 100.0% | 52.5% to 78.8% |
| all new projects | 0.1.0-rc.3 | 90.4% to 97.4% | 46.3% to 64.4% |
| known projects | 0.1.0-rc.5 | 73.8% to 93.8% | 32.8% to 66.9% |
| first projects | 0.1.0-rc.5 | 90.9% to 98.7% | 47.3% to 69.4% |
| held-back projects | 0.1.0-rc.5 | 90.1% to 100.0% | 54.6% to 80.8% |
| all new projects | 0.1.0-rc.5 | 92.1% to 98.1% | 52.9% to 68.6% |
| known projects | 0.2.0-rc.1 | 74.4% to 94.6% | 35.2% to 68.7% |
| first projects | 0.2.0-rc.1 | 93.8% to 100.0% | 49.3% to 71.1% |
| held-back projects | 0.2.0-rc.1 | 97.4% to 100.0% | 58.3% to 83.5% |
| all new projects | 0.2.0-rc.1 | 95.3% to 99.5% | 55.5% to 70.7% |

## Why calls were not named

| Build | Cause | Calls |
| --- | --- | ---: |
| 0.1.0-rc.2 | other-file | 11 |
| 0.1.0-rc.2 | parameter | 84 |
| 0.1.0-rc.2 | no-rule | 40 |
| 0.1.0-rc.2 | name-missing | 5 |
| 0.1.0-rc.3 | other-file | 11 |
| 0.1.0-rc.3 | parameter | 125 |
| 0.1.0-rc.3 | no-rule | 27 |
| 0.1.0-rc.3 | name-missing | 3 |
| 0.1.0-rc.5 | other-file | 11 |
| 0.1.0-rc.5 | parameter | 124 |
| 0.1.0-rc.5 | no-rule | 28 |
| 0.2.0-rc.1 | other-file | 11 |
| 0.2.0-rc.1 | parameter | 124 |
| 0.2.0-rc.1 | no-rule | 18 |

## Crypto outside today's scope, in the files read

| Build | Kind | Uses |
| --- | --- | ---: |
| 0.1.0-rc.2 | key-spec | 15 |
| 0.1.0-rc.2 | random | 28 |
| 0.1.0-rc.2 | keystore | 7 |
| 0.1.0-rc.2 | certificate | 10 |
| 0.1.0-rc.2 | tls | 8 |
| 0.1.0-rc.2 | config | 1 |
| 0.1.0-rc.2 | other | 15 |
| 0.1.0-rc.3 | key-spec | 49 |
| 0.1.0-rc.3 | random | 39 |
| 0.1.0-rc.3 | keystore | 13 |
| 0.1.0-rc.3 | certificate | 20 |
| 0.1.0-rc.3 | tls | 17 |
| 0.1.0-rc.3 | config | 1 |
| 0.1.0-rc.3 | other | 33 |
| 0.1.0-rc.5 | key-spec | 70 |
| 0.1.0-rc.5 | random | 46 |
| 0.1.0-rc.5 | keystore | 13 |
| 0.1.0-rc.5 | certificate | 24 |
| 0.1.0-rc.5 | tls | 21 |
| 0.1.0-rc.5 | config | 1 |
| 0.1.0-rc.5 | other | 57 |
| 0.2.0-rc.1 | key-spec | 70 |
| 0.2.0-rc.1 | random | 46 |
| 0.2.0-rc.1 | keystore | 13 |
| 0.2.0-rc.1 | certificate | 24 |
| 0.2.0-rc.1 | tls | 21 |
| 0.2.0-rc.1 | config | 1 |
| 0.2.0-rc.1 | other | 57 |

## Agreement between the two labelers

| Labels | Build | Checked by both | Agreed | Agreed, share |
| --- | --- | ---: | ---: | ---: |
| Calls labeled correct | 0.1.0-rc.2 | 29 | 29 | 100.0% |
| Calls labeled correct | 0.1.0-rc.3 | 40 | 40 | 100.0% |
| Calls labeled correct | 0.1.0-rc.5 | 47 | 47 | 100.0% |
| Calls labeled correct | 0.2.0-rc.1 | 49 | 49 | 100.0% |
| Calls listed in 38 files | each project's first | 42 | 42 | 100.0% |

## Inputs

The SHA-256 of every file these tables come from. The same files give the same tables.

| File | SHA-256 |
| --- | --- |
| `score.py` | `b5c5f8269f727245956871c058cd8712c3ca72037e709e3a0cd652439f06140f` |
| `projects.tsv` | `83cc1b1117210827c306e08a143e18b2e6c294e093ca545ad201cf5c4006c79a` |
| `labels/precision.tsv` | `d55efe9fbef11a450a33045ec44756bc09b2680a0cde67f850c686199ec1c24f` |
| `labels/files.tsv` | `7a5d6c343c9f0dd0ec51b1fb98e1d3a2b7b6a4a21581ec3b4769b644c07804e6` |
| `labels/recall.tsv` | `c37948e37934296f4be880efcc830eedd892632b26bec7712ecc4fe7b557880f` |
| `labels/second-precision.tsv` | `f5ea3493716894fd24c295bcd11f279c6694d76a8e5412773e12fd938ceae54c` |
| `labels/second-files.tsv` | `4ef002a964ce63ab563d5a015bea8ef859f6c305894319d9986f05dc2d85864a` |
| `labels/second-recall.tsv` | `7efeffd12d45b16f7deb7aaa59052091d0b4dc652e406841dab3dbc8ab66b0ba` |
| `labels/changes.tsv` | `d347085367a367a49add81220d11565a96e7e8ff3757c1ebf251a53710956acf` |
| The binary of `scans-0.1.0-rc.2`, `shorline 0.1.0-rc.2` | `8e334ac2fe8ca1c4e02dd7b5bfdb279c13519fbbf9e0e4f5982a8ba183f7348b` |
| `scans-0.1.0-rc.2/keycloak.sarif` | `744f97ed3e39b8929afc2852dffde2d4bce2419588f3dd66fab0096db0a53793` |
| `scans-0.1.0-rc.2/keycloak.cdx.json`, without its serial number and timestamp | `815d6efad07f1c861471bd517d4d558fffd196b4bbda9220e9745d3c49316fa6` |
| `scans-0.1.0-rc.2/web3j.sarif` | `78b4923d0621dd63554a202c83073aad9a9352177d3573fa08ce149587ef83a0` |
| `scans-0.1.0-rc.2/web3j.cdx.json`, without its serial number and timestamp | `6f0704d9a0bea474cefff67acf6882909634d1677e6620607ef4336c615f1417` |
| `scans-0.1.0-rc.2/jjwt.sarif` | `4991870d3c501a67537b5f02bd0ee320b24d894e8ee32ba46794c7917a6c9560` |
| `scans-0.1.0-rc.2/jjwt.cdx.json`, without its serial number and timestamp | `535fc7897b7cd183b7b0b29903d7992f8d5cc34ecb1dea9311105ef124bc9652` |
| `scans-0.1.0-rc.2/spring-security.sarif` | `18316c9ad71b2dac30e81588b9184cc7b74dc7fe5bb579d4a93f68cbd18de031` |
| `scans-0.1.0-rc.2/spring-security.cdx.json`, without its serial number and timestamp | `91bff0052a26fe63c00a48c0bb53111ada996c0b98677ca0d73cbfe7349f09d9` |
| `scans-0.1.0-rc.2/kafka.sarif` | `1718dc636c8296a8fe25bd280af9252e1c3f5f165cb928b3900962163620c9aa` |
| `scans-0.1.0-rc.2/kafka.cdx.json`, without its serial number and timestamp | `c6a915b29c9b187e55d80796b9e79eeaa29c7fe83b0ac8dff49ef6e19048f794` |
| `scans-0.1.0-rc.2/mina-sshd.sarif` | `d317a42fcf8409b13c862b1bbf5f0840a3369ed3908841b7204ab48105f3b316` |
| `scans-0.1.0-rc.2/mina-sshd.cdx.json`, without its serial number and timestamp | `ae1799e47619ed3bf493d9a08f735201e4605f3dce77d30fbefd2b0df0fc83d5` |
| `scans-0.1.0-rc.2/cxf.sarif` | `8cb976173eb415b07f2b2908e008d0e7fd603e22ac8b6a6e38709b4e4d4a5e6d` |
| `scans-0.1.0-rc.2/cxf.cdx.json`, without its serial number and timestamp | `8d683e708a0b1588911c591e0b6eed1fccb155804f0ca9b1b26e4ac9bce62c77` |
| `scans-0.1.0-rc.2/pdfbox.sarif` | `0e63287d09f85a9c5edffa9ae69cdbb8abe85b84e765b74a5666955d3181e2fb` |
| `scans-0.1.0-rc.2/pdfbox.cdx.json`, without its serial number and timestamp | `93aa57e71d0bf09784154e0fccb2198d1c85015d989f8090f5012f7a22e9f3f4` |
| `scans-0.1.0-rc.2/wildfly-elytron.sarif` | `80c0311196549e586b5efe5988855916e0f8358a6542d211c2ee45e89eda73a2` |
| `scans-0.1.0-rc.2/wildfly-elytron.cdx.json`, without its serial number and timestamp | `ab85490286071d66fcd78e6758fa72088d5e72768a4c7bf4d2952674077cfd6d` |
| The binary of `scans-0.1.0-rc.3`, `shorline 0.1.0-rc.3` | `5e53b151fda432378eeb8b5122be5180373f0afdf1b0e8f0496d23a2abe9a01c` |
| `scans-0.1.0-rc.3/keycloak.sarif` | `99c17fe370459de5b52c67cbacbae61d072f38a7333ed3ac4fc0af181e9e22b0` |
| `scans-0.1.0-rc.3/keycloak.cdx.json`, without its serial number and timestamp | `8ec1275df5dbf12681d6bc85003d2e7fc725bf6ff5c34fccb4bc89b5e648330b` |
| `scans-0.1.0-rc.3/web3j.sarif` | `0746034440efe766be84927b714267d9a62a90dd04238d4c0ab0cb352e6ea4ec` |
| `scans-0.1.0-rc.3/web3j.cdx.json`, without its serial number and timestamp | `7974b4813cb5aff80a1ebd0d852c75b7ed14312b420eb3ae070fde914a5b809c` |
| `scans-0.1.0-rc.3/jjwt.sarif` | `9fd545ebca2c12407a253782f241a68aba7e5cbbf9361fc48aa272045204855e` |
| `scans-0.1.0-rc.3/jjwt.cdx.json`, without its serial number and timestamp | `80c98d2fa135af61e8bd26c050e9a3d6f9d91a357c41fbdaab7c226d3b28392a` |
| `scans-0.1.0-rc.3/spring-security.sarif` | `c79a005fadb257cf1e3d937ee50d3a56bdee9196fa8ae9bc5f87ef1fb3cfa711` |
| `scans-0.1.0-rc.3/spring-security.cdx.json`, without its serial number and timestamp | `26c6f9f4dc8c0a7ba63485b59369260a91a08944fd92c9e9291155e88474f783` |
| `scans-0.1.0-rc.3/kafka.sarif` | `6f817ba3a7ba366d2cec5a2d092c86ddb76a2a429858e5eec141c0e73e3da6e4` |
| `scans-0.1.0-rc.3/kafka.cdx.json`, without its serial number and timestamp | `8bc8d9a5998c6320c2d675cd08f8375340786e981902e19ce9cb535193fe40fd` |
| `scans-0.1.0-rc.3/mina-sshd.sarif` | `5fdaa4e55638ca135f9ed3d22e65168528cfa10bb9f85754d3dfebf9a8680624` |
| `scans-0.1.0-rc.3/mina-sshd.cdx.json`, without its serial number and timestamp | `720be8bcf33bf86bff2d798c95957f46c051328108d03ffd105144b36583e83d` |
| `scans-0.1.0-rc.3/cxf.sarif` | `013a98049de41841e4d3f7eb8581d021b822c70fde4a557d7bce9d22bf71122f` |
| `scans-0.1.0-rc.3/cxf.cdx.json`, without its serial number and timestamp | `582a3cdc84314bd162f0e7421b01384e841a0764f9d4a2d182a1ac32f31fb236` |
| `scans-0.1.0-rc.3/pdfbox.sarif` | `539ec4379ff65c02e2cfb7e745acdce4a1a483de25bbe994caf918bc34b60ad8` |
| `scans-0.1.0-rc.3/pdfbox.cdx.json`, without its serial number and timestamp | `367f51f645c22f56a4c3c781c91891c9b461c89ef1dc97ff774f5fa69ef5729f` |
| `scans-0.1.0-rc.3/wildfly-elytron.sarif` | `32ee38849a5404582c26b7213ebcb583ea38f20dd99318f571206b314134b74b` |
| `scans-0.1.0-rc.3/wildfly-elytron.cdx.json`, without its serial number and timestamp | `4cbeaad890a3a2236cf7c48040cbfd955e0227f3f28a5d4ee76507a02c50f681` |
| `scans-0.1.0-rc.3/jenkins.sarif` | `ff5c7fc545437a7fc42d3d89040d609924531a63f61eaf7938ddac490eb1ba4a` |
| `scans-0.1.0-rc.3/jenkins.cdx.json`, without its serial number and timestamp | `10043cff7ef6a2e487bb50ae4cfbf302382d772fbdbb4743759252843ef26c30` |
| `scans-0.1.0-rc.3/netty.sarif` | `b44684746425e3f810d7339cf2db80669a2c8a5474cd6a59a50459837e84ff6c` |
| `scans-0.1.0-rc.3/netty.cdx.json`, without its serial number and timestamp | `6108f7840834232389d66aea0e38fc15b39017df7ba4fa8afd57ed55e623cead` |
| `scans-0.1.0-rc.3/nifi.sarif` | `e6c40e1c2fdc54ed956909dba4fec1a2cc49383714166f62f9000bf281edabfd` |
| `scans-0.1.0-rc.3/nifi.cdx.json`, without its serial number and timestamp | `7e309f1bb090f8663bb9dbc9170989364d712dbc2629a11f670a8b6ca7bfe912` |
| The binary of `scans-0.1.0-rc.5`, `shorline 0.1.0-rc.5` | `a3533f000541cab1225137abcaeaf744e80ef844ac007e98f4be69bc4ab1ea81` |
| `scans-0.1.0-rc.5/keycloak.sarif` | `3ed8a906233d4da91a406ab0fedabb598f72dfd25a4b3066d79edd40f27992dc` |
| `scans-0.1.0-rc.5/keycloak.cdx.json`, without its serial number and timestamp | `d1805bfa0cfdd2111f9e09773bc2ec440f42fbbcc73851396a9af7516ec6b1d0` |
| `scans-0.1.0-rc.5/web3j.sarif` | `db8165ce1235f338aeb91903165d97b929de2e09a333ccfb13e4605d217aa8a4` |
| `scans-0.1.0-rc.5/web3j.cdx.json`, without its serial number and timestamp | `5524760426ac226a4d0a5d1552848ee99fc784534baa13dc41ba80b26ceb7b28` |
| `scans-0.1.0-rc.5/jjwt.sarif` | `cdaea813277b442ba1e8752a86766fd1aab525974899bac0ee3a477799014842` |
| `scans-0.1.0-rc.5/jjwt.cdx.json`, without its serial number and timestamp | `70d7fe89c5cce0631b7c411c1c4dab81dab2b0d6b5d92ea78f7a33432aaef0aa` |
| `scans-0.1.0-rc.5/spring-security.sarif` | `847398d45d3e6b0a598a92ff44ecafac69299fedc0e1eda03cdf45c464d08a56` |
| `scans-0.1.0-rc.5/spring-security.cdx.json`, without its serial number and timestamp | `c24d6aba4b387ad7dc82703a17c8523335168234494aff979aacb9b03eb73ec7` |
| `scans-0.1.0-rc.5/kafka.sarif` | `10421a7aa229b4fbc36bc129d6936dde6eb8052ff99ef0ca51c02092aaab573f` |
| `scans-0.1.0-rc.5/kafka.cdx.json`, without its serial number and timestamp | `d99cd61f3e01178994c3318cb072aa243148a3d1969490018e3918b37d170381` |
| `scans-0.1.0-rc.5/mina-sshd.sarif` | `5c0275f191df48721b2384dcb4ec4818c64ef4d3893c8769f623fbd91f917045` |
| `scans-0.1.0-rc.5/mina-sshd.cdx.json`, without its serial number and timestamp | `588f7d765f5aefa3c32731e9232d88416450bf590600e71949ec9c6242a7d72f` |
| `scans-0.1.0-rc.5/cxf.sarif` | `de7cbf2c699ea94011e37d4539d8c2ba8973d9c158a85b5c28eba9831080bf8e` |
| `scans-0.1.0-rc.5/cxf.cdx.json`, without its serial number and timestamp | `e2550c37810c754902cd541f9cebcda700a11cfbab47ca1ddc381c9043ca31dc` |
| `scans-0.1.0-rc.5/pdfbox.sarif` | `6306cb155a55058d88cca7aee19886d394381b86ca01fbc48fded2d3a0b68db4` |
| `scans-0.1.0-rc.5/pdfbox.cdx.json`, without its serial number and timestamp | `f90a317fbeb6085dc4e582ced9c5417e70bbbc5f59b8d53f545015f724a9f712` |
| `scans-0.1.0-rc.5/wildfly-elytron.sarif` | `a51d3d916e95088434ed792afec1ae124315d9d3199f16b3819b45b1f8bec01f` |
| `scans-0.1.0-rc.5/wildfly-elytron.cdx.json`, without its serial number and timestamp | `cf2220f4e1ca85c903174e8d1f5c7dc267bff4af6d66445d363e93d7f8403ae4` |
| `scans-0.1.0-rc.5/jenkins.sarif` | `3ad7710d005f8cf29571d0dee8b499542c4b85bb9b875f465dffd9122d608a3b` |
| `scans-0.1.0-rc.5/jenkins.cdx.json`, without its serial number and timestamp | `56222ab3c8521ca46e97be7352cc90d79bd2071ed41ab67da9f9629df81e9f20` |
| `scans-0.1.0-rc.5/netty.sarif` | `ac180808b292a440011a514121dada378f2a00dabb3753b5622c23eec69f89c9` |
| `scans-0.1.0-rc.5/netty.cdx.json`, without its serial number and timestamp | `71cf3de8bd99c53439bc7f745eff862d47fe748d391965d991cda1c2e2e3cef3` |
| `scans-0.1.0-rc.5/nifi.sarif` | `0363e94ca7c38f614b5f169d15dc68042bea7c71b2a358da6471e534218455c3` |
| `scans-0.1.0-rc.5/nifi.cdx.json`, without its serial number and timestamp | `3a1db8f123869363a03009b22579324607c5dc34ed846597405b3eafd7a7e61b` |
| `scans-0.1.0-rc.5/tomcat.sarif` | `7f4eb7df2fcee35928c4fde7618026347601b906e986c78fd61aeb55a5e2e9a0` |
| `scans-0.1.0-rc.5/tomcat.cdx.json`, without its serial number and timestamp | `87a2e8eb8c1db27522f2f60432893627bc67b95e8afd28e6b7785c2d3cd8f358` |
| `scans-0.1.0-rc.5/cas.sarif` | `c948e81de9262136e3410ff1b7684d3bfcfa0162e2cafde03e45eac8e10b5c91` |
| `scans-0.1.0-rc.5/cas.cdx.json`, without its serial number and timestamp | `ca10040d750e1db760c88a3b35cb62f5c52dc7adff3cf63c4caf3b3fd647a47b` |
| The binary of `scans-0.2.0-rc.1`, `shorline 0.2.0-rc.1` | `2ea973c4ac59ae96db77771be01052cb719de5f29eae8c39673836089bbfb93c` |
| `scans-0.2.0-rc.1/keycloak.sarif` | `cec96ab0909eebb690ef7a6fe953149a878a9a14280ae1ecc480e30f8d58ab98` |
| `scans-0.2.0-rc.1/keycloak.cdx.json`, without its serial number and timestamp | `9e63ed52e926ed6b6ba6931981eed585a2f7fce3696e31bf9129c5af24ca60fd` |
| `scans-0.2.0-rc.1/web3j.sarif` | `e4a6e9119e511576d2bf312c6d205943fbbe55f80b648612414cc39e42bee7e3` |
| `scans-0.2.0-rc.1/web3j.cdx.json`, without its serial number and timestamp | `5bf07ae199b09e3d38015eeb3db5163602ee2e703a76f5d01398cd132b72e956` |
| `scans-0.2.0-rc.1/jjwt.sarif` | `47953a0e7ad87bd02b187a4a2a0b88c4a4116c011ae27fda50d47bb8baddb489` |
| `scans-0.2.0-rc.1/jjwt.cdx.json`, without its serial number and timestamp | `4708ebfe66072af170d868f09cf09293bcb23877b2b4fd6af5086ba1d771785f` |
| `scans-0.2.0-rc.1/spring-security.sarif` | `4205a7183c11741556780439a896f08dff4d4fe0a807fe956a19c2e74873f15c` |
| `scans-0.2.0-rc.1/spring-security.cdx.json`, without its serial number and timestamp | `2c6024ccadd4b41265c115e5016b356f2d3c78c95cd884184c0470e28e19e51d` |
| `scans-0.2.0-rc.1/kafka.sarif` | `25f565db009c621865e1a822110029188cb3645187a62f72e0d3294ac39e8d2e` |
| `scans-0.2.0-rc.1/kafka.cdx.json`, without its serial number and timestamp | `cb8a5e175cdcab516727c96c283cbe7629b67dd622c67db7a44fa74cbe75164a` |
| `scans-0.2.0-rc.1/mina-sshd.sarif` | `fbe07bec811c164f26a88a4625bb132cceade8b1ad99e688bbf16144ef01c115` |
| `scans-0.2.0-rc.1/mina-sshd.cdx.json`, without its serial number and timestamp | `5314d502c58c92ecffd15a6ee5993fe2b06a791c87201d8432df24a128b2d940` |
| `scans-0.2.0-rc.1/cxf.sarif` | `d85782ea9243d3b8b8adc7c21ed60a2734b20649ee84f94f9fe87650e92dbc58` |
| `scans-0.2.0-rc.1/cxf.cdx.json`, without its serial number and timestamp | `1080ef81c0a0c682a9d4fe3a82a7b966254ef88fc45127b617eb018168a61202` |
| `scans-0.2.0-rc.1/pdfbox.sarif` | `bb704096797bb00f9f9d91ce7466ee3f29190110f407684ca7bfe431f18f99dc` |
| `scans-0.2.0-rc.1/pdfbox.cdx.json`, without its serial number and timestamp | `d7362e56c888a16c1f2d4c7ca4fdcb3715547fc7d38eba427d687421f2179de5` |
| `scans-0.2.0-rc.1/wildfly-elytron.sarif` | `cf3640f8ae0f17b7e8c928e517b275b1af43f20b422d4947630cb48199d35426` |
| `scans-0.2.0-rc.1/wildfly-elytron.cdx.json`, without its serial number and timestamp | `27f0dd8d3dc5d5c074248f7fc1a506d365bfcc854133f4fdf8d95963408ef632` |
| `scans-0.2.0-rc.1/jenkins.sarif` | `608f7a6ce3417b01e98caf9c494a716eaab082b0f817295ad612349d2e7bef23` |
| `scans-0.2.0-rc.1/jenkins.cdx.json`, without its serial number and timestamp | `8f7fd1ad505f96c2c72f49d99db6f848da0033af9c81230ba8bede38dc811065` |
| `scans-0.2.0-rc.1/netty.sarif` | `47a4051ca8d17e0bb0b6485c584cac72aba2abd547249b46dd4ba542eeda04f2` |
| `scans-0.2.0-rc.1/netty.cdx.json`, without its serial number and timestamp | `1d8044572c125aad0341edfbaa73ef4e13b6afe6e0945e769376d50503b5eabd` |
| `scans-0.2.0-rc.1/nifi.sarif` | `3badf4c75d471412f09813f8effcdf9a4c6420438590b48243364b430d790f94` |
| `scans-0.2.0-rc.1/nifi.cdx.json`, without its serial number and timestamp | `16b582576a66e2c69b388f5d68079dd7aa04ef76b5eca8bd987864d0c0afc96f` |
| `scans-0.2.0-rc.1/tomcat.sarif` | `16d4d419e93ca04749783ea7081f9014383fdbc318fe13f09308806e9c9719d4` |
| `scans-0.2.0-rc.1/tomcat.cdx.json`, without its serial number and timestamp | `614d872447415710efeaf344df2f826f2936ec27708febe0557627949b6d066c` |
| `scans-0.2.0-rc.1/cas.sarif` | `88d7135d58c4308c924bbc34df1b063009eebdb1f95cf3d214ff5b82a8cd1176` |
| `scans-0.2.0-rc.1/cas.cdx.json`, without its serial number and timestamp | `ed0029daf00f0f344df72c13c72f7353c71a20653ad64b55e071008d889f33c7` |
