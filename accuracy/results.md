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
| wxjava | unseen | `6a76e26430310406cd278469a818d53909489274` |
| hutool | unseen | `87ec11862baae72914df703e25939eb44a8a843c` |
| shardingsphere | unseen | `cdf9e0b2a1e80bd521b0e2cce1b8f733fb1d6ae7` |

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
| known projects | 0.3.0-rc.1 | 55 | 55 | 100.0% | 93.5% to 100.0% |
| first projects | 0.3.0-rc.1 | 81 | 81 | 100.0% | 95.5% to 100.0% |
| held-back projects | 0.3.0-rc.1 | 44 | 44 | 100.0% | 92.0% to 100.0% |
| reserve projects | 0.3.0-rc.1 | 13 | 13 | - | - |
| unseen projects | 0.3.0-rc.1 | 35 | 35 | 100.0% | 90.1% to 100.0% |
| all new projects | 0.3.0-rc.1 | 138 | 138 | 100.0% | 97.3% to 100.0% |
| keycloak | 0.3.0-rc.1 | 50 | 50 | 100.0% | - |
| web3j | 0.3.0-rc.1 | 3 | 3 | - | - |
| jjwt | 0.3.0-rc.1 | 2 | 2 | - | - |
| spring-security | 0.3.0-rc.1 | 11 | 11 | - | - |
| kafka | 0.3.0-rc.1 | 8 | 8 | - | - |
| mina-sshd | 0.3.0-rc.1 | 2 | 2 | - | - |
| cxf | 0.3.0-rc.1 | 11 | 11 | - | - |
| pdfbox | 0.3.0-rc.1 | 2 | 2 | - | - |
| wildfly-elytron | 0.3.0-rc.1 | 39 | 39 | 100.0% | - |
| jenkins | 0.3.0-rc.1 | 16 | 16 | - | - |
| netty | 0.3.0-rc.1 | 9 | 9 | - | - |
| nifi | 0.3.0-rc.1 | 19 | 19 | - | - |
| tomcat | 0.3.0-rc.1 | 13 | 13 | - | - |
| cas | 0.3.0-rc.1 | 8 | 8 | - | - |
| wxjava | 0.3.0-rc.1 | 17 | 17 | - | - |
| hutool | 0.3.0-rc.1 | 11 | 11 | - | - |
| shardingsphere | 0.3.0-rc.1 | 7 | 7 | - | - |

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
| known projects | 0.3.0-rc.1 | 15 | 15 | - | - |
| first projects | 0.3.0-rc.1 | 85 | 85 | 100.0% | 95.7% to 100.0% |
| held-back projects | 0.3.0-rc.1 | 31 | 31 | 100.0% | 89.0% to 100.0% |
| reserve projects | 0.3.0-rc.1 | 12 | 12 | - | - |
| unseen projects | 0.3.0-rc.1 | 16 | 16 | - | - |
| all new projects | 0.3.0-rc.1 | 128 | 128 | 100.0% | 97.1% to 100.0% |
| keycloak | 0.3.0-rc.1 | 15 | 15 | - | - |
| spring-security | 0.3.0-rc.1 | 15 | 15 | - | - |
| kafka | 0.3.0-rc.1 | 10 | 10 | - | - |
| mina-sshd | 0.3.0-rc.1 | 15 | 15 | - | - |
| cxf | 0.3.0-rc.1 | 11 | 11 | - | - |
| pdfbox | 0.3.0-rc.1 | 9 | 9 | - | - |
| wildfly-elytron | 0.3.0-rc.1 | 15 | 15 | - | - |
| jenkins | 0.3.0-rc.1 | 2 | 2 | - | - |
| netty | 0.3.0-rc.1 | 14 | 14 | - | - |
| nifi | 0.3.0-rc.1 | 15 | 15 | - | - |
| tomcat | 0.3.0-rc.1 | 12 | 12 | - | - |
| cas | 0.3.0-rc.1 | 10 | 10 | - | - |
| wxjava | 0.3.0-rc.1 | 15 | 15 | - | - |
| hutool | 0.3.0-rc.1 | 1 | 1 | - | - |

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
| known projects | 0.3.0-rc.1 | 23 | 23 | 100.0% | 85.7% to 100.0% |
| first projects | 0.3.0-rc.1 | 59 | 59 | 100.0% | 93.9% to 100.0% |
| held-back projects | 0.3.0-rc.1 | 33 | 33 | 100.0% | 89.6% to 100.0% |
| reserve projects | 0.3.0-rc.1 | 7 | 7 | - | - |
| unseen projects | 0.3.0-rc.1 | 25 | 25 | 100.0% | 86.7% to 100.0% |
| all new projects | 0.3.0-rc.1 | 99 | 99 | 100.0% | 96.3% to 100.0% |
| keycloak | 0.3.0-rc.1 | 15 | 15 | - | - |
| web3j | 0.3.0-rc.1 | 8 | 8 | - | - |
| spring-security | 0.3.0-rc.1 | 15 | 15 | - | - |
| kafka | 0.3.0-rc.1 | 3 | 3 | - | - |
| mina-sshd | 0.3.0-rc.1 | 5 | 5 | - | - |
| cxf | 0.3.0-rc.1 | 4 | 4 | - | - |
| pdfbox | 0.3.0-rc.1 | 11 | 11 | - | - |
| wildfly-elytron | 0.3.0-rc.1 | 15 | 15 | - | - |
| jenkins | 0.3.0-rc.1 | 15 | 15 | - | - |
| netty | 0.3.0-rc.1 | 3 | 3 | - | - |
| nifi | 0.3.0-rc.1 | 15 | 15 | - | - |
| tomcat | 0.3.0-rc.1 | 7 | 7 | - | - |
| cas | 0.3.0-rc.1 | 6 | 6 | - | - |
| wxjava | 0.3.0-rc.1 | 15 | 15 | - | - |
| hutool | 0.3.0-rc.1 | 4 | 4 | - | - |
| shardingsphere | 0.3.0-rc.1 | 6 | 6 | - | - |

## weak-now calls outside test code that the draw did not pick

| Projects | Build | Checked | Correct | Precision | 95% interval |
| --- | --- | ---: | ---: | ---: | --- |
| known projects | 0.3.0-rc.1 | 1 | 1 | - | - |
| keycloak | 0.3.0-rc.1 | 1 | 1 | - | - |

## New findings outside test code that no other group took

New means that the scan of an earlier build lacks the finding, or marks the alert otherwise as a default. Only a draw given that scan takes any: the table of findings that differ counts those draws, and `changes.tsv` names them.

| Projects | Build | Checked | Correct | Precision | 95% interval |
| --- | --- | ---: | ---: | ---: | --- |
| known projects | 0.3.0-rc.1 | 3 | 3 | - | - |
| first projects | 0.3.0-rc.1 | 3 | 3 | - | - |
| held-back projects | 0.3.0-rc.1 | 1 | 1 | - | - |
| all new projects | 0.3.0-rc.1 | 4 | 4 | - | - |
| keycloak | 0.3.0-rc.1 | 3 | 3 | - | - |
| spring-security | 0.3.0-rc.1 | 3 | 3 | - | - |
| nifi | 0.3.0-rc.1 | 1 | 1 | - | - |

## Details of the calls checked

| Build | Right | Wrong | Not reported |
| --- | ---: | ---: | ---: |
| 0.1.0-rc.2 | 64 | 0 | 176 |
| 0.1.0-rc.3 | 105 | 0 | 243 |
| 0.1.0-rc.5 | 139 | 0 | 269 |
| 0.2.0-rc.1 | 145 | 0 | 267 |
| 0.3.0-rc.1 | 222 | 0 | 320 |

## Findings that differ from an earlier build

New findings are those outside test code that the earlier scan lacks, with the alerts it marks otherwise as a default. Each one is drawn for a label, in the group that took it. Lost findings are the named ones of the earlier scan that the later one lacks, of any kind and in test code too; a call that the later scan names otherwise is one lost and one new.

| Build | Earlier build | Projects | New | Marked otherwise | Labeled | Wrong | Lost |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.3.0-rc.1 | 0.2.0-rc.1 | 14 | 64 | 0 | 64 | 0 | 3 |
| 0.3.0-rc.1 | 0.2.0 | 3 | 7 | 0 | 7 | 0 | 1 |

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
| unseen projects | 0.2.0 | 76 | 97 | 86.6% | 62.9% | 97.7% | 70.9% |
| wxjava | 0.2.0 | 30 | 44 | 90.9% | 88.6% | 100.0% | 97.5% |
| hutool | 0.2.0 | 27 | 37 | 75.7% | 24.3% | 93.3% | 30.0% |
| shardingsphere | 0.2.0 | 19 | 16 | - | - | - | - |
| known projects | 0.3.0-rc.1 | 62 | 86 | 85.1% | 57.8% | 100.0% | 67.9% |
| first projects | 0.3.0-rc.1 | 167 | 182 | 97.4% | 68.6% | 100.0% | 70.5% |
| held-back projects | 0.3.0-rc.1 | 81 | 96 | 99.0% | 73.1% | 100.0% | 73.8% |
| reserve projects | 0.3.0-rc.1 | 18 | 16 | - | - | - | - |
| unseen projects | 0.3.0-rc.1 | 76 | 97 | 86.6% | 67.0% | 97.7% | 75.6% |
| all new projects | 0.3.0-rc.1 | 266 | 294 | 97.7% | 70.2% | 100.0% | 71.9% |
| keycloak | 0.3.0-rc.1 | 35 | 50 | 84.0% | 64.0% | 100.0% | 76.2% |
| web3j | 0.3.0-rc.1 | 14 | 14 | - | - | - | - |
| jjwt | 0.3.0-rc.1 | 13 | 22 | 90.9% | 9.1% | 100.0% | 10.0% |
| spring-security | 0.3.0-rc.1 | 35 | 32 | 100.0% | 78.1% | 100.0% | 78.1% |
| kafka | 0.3.0-rc.1 | 18 | 16 | - | - | - | - |
| mina-sshd | 0.3.0-rc.1 | 20 | 10 | - | - | - | - |
| cxf | 0.3.0-rc.1 | 24 | 29 | 100.0% | 48.3% | 100.0% | 48.3% |
| pdfbox | 0.3.0-rc.1 | 15 | 15 | - | - | - | - |
| wildfly-elytron | 0.3.0-rc.1 | 35 | 61 | 95.1% | 68.9% | 100.0% | 72.4% |
| jenkins | 0.3.0-rc.1 | 26 | 45 | 97.8% | 77.8% | 100.0% | 79.5% |
| netty | 0.3.0-rc.1 | 20 | 18 | - | - | - | - |
| nifi | 0.3.0-rc.1 | 35 | 33 | 100.0% | 75.8% | 100.0% | 75.8% |
| tomcat | 0.3.0-rc.1 | 18 | 16 | - | - | - | - |
| cas | 0.3.0-rc.1 | 20 | 19 | - | - | - | - |
| wxjava | 0.3.0-rc.1 | 30 | 44 | 90.9% | 88.6% | 100.0% | 97.5% |
| hutool | 0.3.0-rc.1 | 27 | 37 | 75.7% | 35.1% | 93.3% | 43.3% |
| shardingsphere | 0.3.0-rc.1 | 19 | 16 | - | - | - | - |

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
| unseen projects | 0.2.0 | 76.1% to 94.6% | 47.7% to 80.4% |
| known projects | 0.3.0-rc.1 | 74.4% to 94.6% | 40.9% to 75.9% |
| first projects | 0.3.0-rc.1 | 93.8% to 100.0% | 58.7% to 78.0% |
| held-back projects | 0.3.0-rc.1 | 97.4% to 100.0% | 62.4% to 85.3% |
| unseen projects | 0.3.0-rc.1 | 76.1% to 94.6% | 52.7% to 81.6% |
| all new projects | 0.3.0-rc.1 | 95.3% to 99.5% | 63.1% to 77.4% |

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
| 0.2.0 | parameter | 22 |
| 0.2.0 | no-rule | 13 |
| 0.2.0 | wrapper | 1 |
| 0.3.0-rc.1 | other-file | 2 |
| 0.3.0-rc.1 | parameter | 127 |
| 0.3.0-rc.1 | no-rule | 31 |
| 0.3.0-rc.1 | wrapper | 1 |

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
| 0.2.0 | key-spec | 74 |
| 0.2.0 | random | 7 |
| 0.2.0 | keystore | 1 |
| 0.2.0 | certificate | 3 |
| 0.2.0 | other | 52 |
| 0.3.0-rc.1 | key-spec | 144 |
| 0.3.0-rc.1 | random | 53 |
| 0.3.0-rc.1 | keystore | 14 |
| 0.3.0-rc.1 | certificate | 27 |
| 0.3.0-rc.1 | tls | 21 |
| 0.3.0-rc.1 | config | 1 |
| 0.3.0-rc.1 | other | 109 |

## Agreement between the two labelers

| Labels | Build | Checked by both | Agreed | Agreed, share |
| --- | --- | ---: | ---: | ---: |
| Calls labeled correct | 0.1.0-rc.2 | 29 | 29 | 100.0% |
| Calls labeled correct | 0.1.0-rc.3 | 40 | 40 | 100.0% |
| Calls labeled correct | 0.1.0-rc.5 | 47 | 47 | 100.0% |
| Calls labeled correct | 0.2.0-rc.1 | 49 | 49 | 100.0% |
| Calls labeled correct | 0.3.0-rc.1 | 64 | 64 | 100.0% |
| Calls listed in 46 files | each project's first | 49 | 49 | 100.0% |

## Inputs

The SHA-256 of every file these tables come from. The same files give the same tables.

| File | SHA-256 |
| --- | --- |
| `score.py` | `b5c5f8269f727245956871c058cd8712c3ca72037e709e3a0cd652439f06140f` |
| `projects.tsv` | `83cc1b1117210827c306e08a143e18b2e6c294e093ca545ad201cf5c4006c79a` |
| `labels/precision.tsv` | `3c9594c3565c39600008ad6cc7a3f7aac7ec0b74908582684fffd64e7000211c` |
| `labels/files.tsv` | `e405cbe466e35b0b973a6344746afb727fe9fcfed483db6852d27b5479ca15a5` |
| `labels/recall.tsv` | `a0095934ad7563c93ac28669a74ee64be8fe681cabd1484d27ccd2083d6a9399` |
| `labels/second-precision.tsv` | `be210a6c8eab0799d71419a82e4fa14eec28af3ef28e43a5292071b8ac4c2b99` |
| `labels/second-files.tsv` | `acae275fd751fdcaa4fd1ea0df8c1ed4d8d4bcc286de6af64825180fd0804ce6` |
| `labels/second-recall.tsv` | `ad69c74f3d8595f863e2d1f68c0f4a7d6d06a94ffda08a780115b3ada4693f17` |
| `labels/changes.tsv` | `bdf1743b43cefe4d5539f96e362fd9060facd8cc1e2bfa8e8edfb7eae4b12e5c` |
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
| The binary of `scans-0.2.0`, `shorline 0.2.0` | `4911d80c8ca4d81cd5c2a357145ea5af333993154e8dca2dd9177cf770de6f28` |
| `scans-0.2.0/wxjava.sarif` | `189c1c111fa7d9b289864ebc1738440707e3951b31fe7fb6b990ae068294bd07` |
| `scans-0.2.0/wxjava.cdx.json`, without its serial number and timestamp | `35ee1ec622b19d9b696cd68d81c5df17996118294756a0235db952a335dc4bd4` |
| `scans-0.2.0/hutool.sarif` | `8043a09c18ced8bfdf2aea3d67bf78ad31b44816bc8da8d781434298124d0c85` |
| `scans-0.2.0/hutool.cdx.json`, without its serial number and timestamp | `a390c8769f4c7501e9165de378928bfa8159ac0887728d25b0071504b25171db` |
| `scans-0.2.0/shardingsphere.sarif` | `82c16fd8b95da923510709d103500cf612c11d4896debf7987ed429db5322fcc` |
| `scans-0.2.0/shardingsphere.cdx.json`, without its serial number and timestamp | `15dc6486e20262211c3d0cc77bda5ed2f11fdb2f9bfb45b6047bf620dbcd1a25` |
| The binary of `scans-0.3.0-rc.1`, `shorline 0.3.0-rc.1` | `b219ee76871dbc2b1befb11417b0e79ddeb01e7cdba45f6b4fd023a1eb7b51e1` |
| `scans-0.3.0-rc.1/keycloak.sarif` | `87c070c9e3e35b11f1fd832102f168b055b866963bd8a857c74492b3ada079b7` |
| `scans-0.3.0-rc.1/keycloak.cdx.json`, without its serial number and timestamp | `3db25ed8623157b2d403ec65f7fe2117ca3d6a6b1fb43cba54dc21bc4021ddbd` |
| `scans-0.3.0-rc.1/web3j.sarif` | `35f080d75640708504c01ab4c457eb3daf707e5d7d48d4f7579e907f474beef0` |
| `scans-0.3.0-rc.1/web3j.cdx.json`, without its serial number and timestamp | `2a47888030ed20ee9d462d7c8b7596f1f08b5f38ba641b4028715f6b0241599a` |
| `scans-0.3.0-rc.1/jjwt.sarif` | `2f39dcf01863017b00c452ae0efcfe924c0080495b06afcd9efcfa9a22092ba1` |
| `scans-0.3.0-rc.1/jjwt.cdx.json`, without its serial number and timestamp | `ec0cf37b4d1bac0bc2be8a065cbd55bcdd73ea9100b516e90994e5edb68bebb8` |
| `scans-0.3.0-rc.1/spring-security.sarif` | `72b24c1be181a4ecc42fe73b4d073e10c06444a071bfe04322b9867a979c4f60` |
| `scans-0.3.0-rc.1/spring-security.cdx.json`, without its serial number and timestamp | `e793e0ba779b4b901df2945179fb8799423d342228a5db099cd43b3b410770ca` |
| `scans-0.3.0-rc.1/kafka.sarif` | `e1de17a9e5ca0b0625aa81d0a63b244622d5f17e111e9988e19b7e7bb5a3fe27` |
| `scans-0.3.0-rc.1/kafka.cdx.json`, without its serial number and timestamp | `071a399bd0953400c7fcad02ab51dc373b38c46160518222eaa653dae609abc0` |
| `scans-0.3.0-rc.1/mina-sshd.sarif` | `c9c29e73db369e5f6651aec5c4139b1c7535273d5aa16dd922927df6c9e62bb5` |
| `scans-0.3.0-rc.1/mina-sshd.cdx.json`, without its serial number and timestamp | `4639903a50b5c52205d907204b3c721bd62ab8c7e12f02c48a5741b82ef58273` |
| `scans-0.3.0-rc.1/cxf.sarif` | `9df6a9f1e56c1777f83082099d71eb85e69d68383860496c9abc64f516ece3e7` |
| `scans-0.3.0-rc.1/cxf.cdx.json`, without its serial number and timestamp | `a7f8a4dabe803d08a0463e0ad3dc0049e40b732e82fe5bf4beae30480b30d92c` |
| `scans-0.3.0-rc.1/pdfbox.sarif` | `29532b05c75731625ccf9c1d05af62ac728860d8cc995b3073651d9c06303a06` |
| `scans-0.3.0-rc.1/pdfbox.cdx.json`, without its serial number and timestamp | `9d470b513fb07044e229e31f0f0f3f7d4fe590eba70fa2fe914572958c8b11f0` |
| `scans-0.3.0-rc.1/wildfly-elytron.sarif` | `498acc0fcd58c8b56c5a336decd7002e8df6d8a62f83fd745a36d52aa674cde0` |
| `scans-0.3.0-rc.1/wildfly-elytron.cdx.json`, without its serial number and timestamp | `55db362a2dc7c348592c01c72ced7bcf9ad3177d6a536d659bad7ba97df59cf8` |
| `scans-0.3.0-rc.1/jenkins.sarif` | `de4198c2ff22e26dddead9c486f847af592536fb7532219bce3515e6b0a6e7c8` |
| `scans-0.3.0-rc.1/jenkins.cdx.json`, without its serial number and timestamp | `760c45df4e1e18afc296e65d56e4e1288550d0a53bad94c81af22ac704020c29` |
| `scans-0.3.0-rc.1/netty.sarif` | `b98e75b776bcca28371c4a187fc8cccb1d4493cd07beb5d052cf028fd8968c88` |
| `scans-0.3.0-rc.1/netty.cdx.json`, without its serial number and timestamp | `c1c8f37fc019347c45188fa26868cb6a9824796199e0b3c05f76dca14a9a13c7` |
| `scans-0.3.0-rc.1/nifi.sarif` | `52a24707a47d3683ab2df197cee42ad84348506af34c693988aaf3180715d558` |
| `scans-0.3.0-rc.1/nifi.cdx.json`, without its serial number and timestamp | `0e019ff65c4ffb59347f69ecfc6cd4647e31bae780bfb01e8e5b4f281bee2a01` |
| `scans-0.3.0-rc.1/tomcat.sarif` | `67e6ae5d9d1e2815d894b5ee0aab197584be08b45a53af65ae9596128d916247` |
| `scans-0.3.0-rc.1/tomcat.cdx.json`, without its serial number and timestamp | `9caa7845a22df9e5bc83a0ddf73575921cd607c0531610d2b9c2b2a38cb06e16` |
| `scans-0.3.0-rc.1/cas.sarif` | `6699d75cf9a6dd60a8a257d79fdc92fa4897febe07f74f5fc1fb0cb310d17f1b` |
| `scans-0.3.0-rc.1/cas.cdx.json`, without its serial number and timestamp | `d46d0d5503d51d3e5d1c2b36457c5e62d2a8ba74b5caed59ebec88ddda737e6a` |
| `scans-0.3.0-rc.1/wxjava.sarif` | `281dca4ae422ad7c76b252195f7ff705462b264f4e2a7d0dccf1cfc7b91189a2` |
| `scans-0.3.0-rc.1/wxjava.cdx.json`, without its serial number and timestamp | `d73e0626fdb470b612e8a4ff071b136a27bae2cb1295e627a0d00d3a2378f849` |
| `scans-0.3.0-rc.1/hutool.sarif` | `a08d30837d86d8711c4974fb6a1fe94539003b12ce494ff5cd333bc2753c81ad` |
| `scans-0.3.0-rc.1/hutool.cdx.json`, without its serial number and timestamp | `7fa631851a285258b16e11854655916c2ea67acb05c5cb2d9e37eff2b4fac833` |
| `scans-0.3.0-rc.1/shardingsphere.sarif` | `af767a4dfab97525c43cdd123eaaeef702e5f7470bc171a7ec5250ac1d0d3b56` |
| `scans-0.3.0-rc.1/shardingsphere.cdx.json`, without its serial number and timestamp | `d2e3fe8c861c4a25effdbe34a1eb57243b97b92750089b8eb2a59f87324825b3` |
