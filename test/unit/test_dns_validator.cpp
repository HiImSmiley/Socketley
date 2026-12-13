// The validator against the RFCs' own examples: RFC 4035's signed zone (RSA/SHA-1) and its responses, RFC 5155's NSEC3
// zone and its denials, RFC 6605's ECDSA and RFC 8080's EdDSA keys, DS records and signatures -- each read from the
// RFC's text as printed, checked secure in its window and bogus with a byte of it changed or past it.
#include "doctest.h"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <ctime>
#include <string>
#include <string_view>
#include <vector>

#include "shared/dns/canonical.h"
#include "shared/dns/message.h"
#include "shared/dns/text.h"
#include "shared/dns/validator.h"
#include "shared/dns/wire.h"
#include "shared/util/base64.h"

using namespace socketley::dns;

namespace
{

// RFC 4035 Appendix A: the zone's keys (38519 signs every set here)
constexpr const char* rfc4035_keys = R"rfc(
example. 3600 DNSKEY 256 3 5 (
                              AQOy1bZVvpPqhg4j7EJoM9rI3ZmyEx2OzDBV
                              rZy/lvI5CQePxXHZS4i8dANH4DX3tbHol61e
                              k8EFMcsGXxKciJFHyhl94C+NwILQdzsUlSFo
                              vBZsyl/NX6yEbtw/xN9ZNcrbYvgjjZ/UVPZI
                              ySFNsgEYvh0z2542lzMKR4Dh8uZffQ==
                              )
example. 3600 DNSKEY 257 3 5 (
                              AQOeX7+baTmvpVHb2CcLnL1dMRWbuscRvHXl
                              LnXwDzvqp4tZVKp1sZMepFb8MvxhhW3y/0QZ
                              syCjczGJ1qk8vJe52iOhInKROVLRwxGpMfzP
                              RLMlGybr51bOV/1se0ODacj3DomyB4QB5gKT
                              Yot/K9alk5/j8vfd4jWCWD+E1Sze0Q==
                              )
)rfc";

// RFC 4035 B.1, Answer
constexpr const char* rfc4035_answer = R"rfc(
x.w.example.   3600 IN MX  1 xx.example.
x.w.example.   3600 RRSIG  MX 5 3 3600 20040509183619 (
                           20040409183619 38519 example.
                           Il2WTZ+Bkv+OytBx4LItNW5mjB4RCwhOO8y1
                           XzPHZmZUTVYL7LaA63f6T9ysVBzJRI3KRjAP
                           H3U1qaYnDoN1DrWqmi9RJe4FoObkbcdm7P3I
                           kx70ePCoFgRz1Yq+bVVXCvGuAU4xALv3W/Y1
                           jNSlwZ2mSWKHfxFQxPtLj8s32+k= )
example.       3600 NS     ns1.example.
example.       3600 NS     ns2.example.
example.       3600 RRSIG  NS 5 1 3600 20040509183619 (
                           20040409183619 38519 example.
                           gl13F00f2U0R+SWiXXLHwsMY+qStYy5k6zfd
                           EuivWc+wd1fmbNCyql0Tk7lHTX6UOxc8AgNf
                           4ISFve8XqF4q+o9qlnqIzmppU3LiNeKT4FZ8
                           RO5urFOvoMRTbQxW3U0hXWuggE4g3ZpsHv48
                           0HjMeRaZB/FRPGfJPajngcq6Kwg= )
xx.example.    3600 IN A   192.0.2.10
xx.example.    3600 RRSIG  A 5 2 3600 20040509183619 (
                           20040409183619 38519 example.
                           kBF4YxMGWF0D8r0cztL+2fWWOvN1U/GYSpYP
                           7SoKoNQ4fZKyk+weWGlKLIUM+uE1zjVTPXoa
                           0Z6WG0oZp46rkl1EzMcdMgoaeUzzAJ2BMq+Y
                           VdxG9IK1yZkYGY9AgbTOGPoAgbJyO9EPULsx
                           kbIDV6GPPSZVusnZU6OMgdgzHV4= )
xx.example.    3600 AAAA   2001:db8::f00:baaa
xx.example.    3600 RRSIG  AAAA 5 2 3600 20040509183619 (
                           20040409183619 38519 example.
                           Zzj0yodDxcBLnnOIwDsuKo5WqiaK24DlKg9C
                           aGaxDFiKgKobUj2jilYQHpGFn2poFRetZd4z
                           ulyQkssz2QHrVrPuTMS22knudCiwP4LWpVTr
                           U4zfeA+rDz9stmSBP/4PekH/x2IoAYnwctd/
                           xS9cL2QgW7FChw16mzlkH6/vsfs= )
ns1.example.   3600 IN A   192.0.2.1
ns1.example.   3600 RRSIG  A 5 2 3600 20040509183619 (
                           20040409183619 38519 example.
                           F1C9HVhIcs10cZU09G5yIVfKJy5yRQQ3qVet
                           5pGhp82pzhAOMZ3K22JnmK4c+IjUeFp/to06
                           im5FVpHtbFisdjyPq84bhTv8vrXt5AB1wNB+
                           +iAqvIfdgW4sFNC6oADb1hK8QNauw9VePJhK
                           v/iVXSYC0b7mPSU+EOlknFpVECs= )
ns2.example.   3600 IN A   192.0.2.2
ns2.example.   3600 RRSIG  A 5 2 3600 20040509183619 (
                           20040409183619 38519 example.
                           V7cQRw1TR+knlaL1z/psxlS1PcD37JJDaCMq
                           Qo6/u1qFQu6x+wuDHRH22Ap9ulJPQjFwMKOu
                           yfPGQPC8KzGdE3vt5snFEAoE1Vn3mQqtu7SO
                           6amIjk13Kj/jyJ4nGmdRIc/3cM3ipXFhNTKq
                           rdhx8SZ0yy4ObIRzIzvBFLiSS8o= )
)rfc";

// RFC 4035 B.2, Name Error: ml.example. A
constexpr const char* rfc4035_name_error = R"rfc(
example.       3600 IN SOA ns1.example. bugs.x.w.example. (
                           1081539377
                           3600
                           300
                           3600000
                           3600
                           )
example.       3600 RRSIG  SOA 5 1 3600 20040509183619 (
                           20040409183619 38519 example.
                           ONx0k36rcjaxYtcNgq6iQnpNV5+drqYAsC9h
                           7TSJaHCqbhE67Sr6aH2xDUGcqQWu/n0UVzrF
                           vkgO9ebarZ0GWDKcuwlM6eNB5SiX2K74l5LW
                           DA7S/Un/IbtDq4Ay8NMNLQI7Dw7n4p8/rjkB
                           jV7j86HyQgM5e7+miRAz8V01b0I= )
b.example.     3600 NSEC   ns1.example. NS RRSIG NSEC
b.example.     3600 RRSIG  NSEC 5 2 3600 20040509183619 (
                           20040409183619 38519 example.
                           GNuxHn844wfmUhPzGWKJCPY5ttEX/RfjDoOx
                           9ueK1PtYkOWKOOdiJ/PJKCYB3hYX+858dDWS
                           xb2qnV/LSTCNVBnkm6owOpysY97MVj5VQEWs
                           0lm9tFoqjcptQkmQKYPrwUnCSNwvvclSF1xZ
                           vhRXgWT7OuFXldoCG6TfVFMs9xE= )
example.       3600 NSEC   a.example. NS SOA MX RRSIG NSEC DNSKEY
example.       3600 RRSIG  NSEC 5 1 3600 20040509183619 (
                           20040409183619 38519 example.
                           O0k558jHhyrC97ISHnislm4kLMW48C7U7cBm
                           FTfhke5iVqNRVTB1STLMpgpbDIC9hcryoO0V
                           Z9ME5xPzUEhbvGnHd5sfzgFVeGxr5Nyyq4tW
                           SDBgIBiLQUv1ivy29vhXy7WgR62dPrZ0PWvm
                           jfFJ5arXf4nPxp/kEowGgBRzY/U= )
)rfc";

// RFC 4035 B.3, No Data Error: ns1.example. MX
constexpr const char* rfc4035_no_data = R"rfc(
example.       3600 IN SOA ns1.example. bugs.x.w.example. (
                           1081539377
                           3600
                           300
                           3600000
                           3600
                           )
example.       3600 RRSIG  SOA 5 1 3600 20040509183619 (
                           20040409183619 38519 example.
                           ONx0k36rcjaxYtcNgq6iQnpNV5+drqYAsC9h
                           7TSJaHCqbhE67Sr6aH2xDUGcqQWu/n0UVzrF
                           vkgO9ebarZ0GWDKcuwlM6eNB5SiX2K74l5LW
                           DA7S/Un/IbtDq4Ay8NMNLQI7Dw7n4p8/rjkB
                           jV7j86HyQgM5e7+miRAz8V01b0I= )
ns1.example.   3600 NSEC   ns2.example. A RRSIG NSEC
ns1.example.   3600 RRSIG  NSEC 5 2 3600 20040509183619 (
                           20040409183619 38519 example.
                           I4hj+Kt6+8rCcHcUdolks2S+Wzri9h3fHas8
                           1rGN/eILdJHN7JpV6lLGPIh/8fIBkfvdyWnB
                           jjf1q3O7JgYO1UdI7FvBNWqaaEPJK3UkddBq
                           ZIaLi8Qr2XHkjq38BeQsbp8X0+6h4ETWSGT8
                           IZaIGBLryQWGLw6Y6X8dqhlnxJM= )
)rfc";

// RFC 4035 B.6, Wildcard Expansion: a.z.w.example. MX
constexpr const char* rfc4035_wildcard = R"rfc(
a.z.w.example. 3600 IN MX  1 ai.example.
a.z.w.example. 3600 RRSIG  MX 5 2 3600 20040509183619 (
                           20040409183619 38519 example.
                           OMK8rAZlepfzLWW75Dxd63jy2wswESzxDKG2
                           f9AMN1CytCd10cYISAxfAdvXSZ7xujKAtPbc
                           tvOQ2ofO7AZJ+d01EeeQTVBPq4/6KCWhqe2X
                           TjnkVLNvvhnc0u28aoSsG0+4InvkkOHknKxw
                           4kX18MMR34i8lC36SR5xBni8vHI= )
example.       3600 NS     ns1.example.
example.       3600 NS     ns2.example.
example.       3600 RRSIG  NS 5 1 3600 20040509183619 (
                           20040409183619 38519 example.
                           gl13F00f2U0R+SWiXXLHwsMY+qStYy5k6zfd
                           EuivWc+wd1fmbNCyql0Tk7lHTX6UOxc8AgNf
                           4ISFve8XqF4q+o9qlnqIzmppU3LiNeKT4FZ8
                           RO5urFOvoMRTbQxW3U0hXWuggE4g3ZpsHv48
                           0HjMeRaZB/FRPGfJPajngcq6Kwg= )
x.y.w.example. 3600 NSEC   xx.example. MX RRSIG NSEC
x.y.w.example. 3600 RRSIG  NSEC 5 4 3600 20040509183619 (
                           20040409183619 38519 example.
                           OvE6WUzN2ziieJcvKPWbCAyXyP6ef8cr6Csp
                           ArVSTzKSquNwbezZmkU7E34o5lmb6CWSSSpg
                           xw098kNUFnHcQf/LzY2zqRomubrNQhJTiDTX
                           a0ArunJQCzPjOYq5t0SLjm6qp6McJI1AP5Vr
                           QoKqJDCLnoAlcPOPKAm/jJkn3jk= )
ai.example.    3600 IN A   192.0.2.9
ai.example.    3600 RRSIG  A 5 2 3600 20040509183619 (
                           20040409183619 38519 example.
                           pAOtzLP2MU0tDJUwHOKE5FPIIHmdYsCgTb5B
                           ERGgpnJluA9ixOyf6xxVCgrEJW0WNZSsJicd
                           hBHXfDmAGKUajUUlYSAH8tS4ZnrhyymIvk3u
                           ArDu2wfT130e9UHnumaHHMpUTosKe22PblOy
                           6zrTpg9FkS0XGVmYRvOTNYx2HvQ= )
ai.example.    3600 AAAA   2001:db8::f00:baa9
ai.example.    3600 RRSIG  AAAA 5 2 3600 20040509183619 (
                           20040409183619 38519 example.
                           nLcpFuXdT35AcE+EoafOUkl69KB+/e56XmFK
                           kewXG2IadYLKAOBIoR5+VoQV3XgTcofTJNsh
                           1rnF6Eav2zpZB3byI6yo2bwY8MNkr4A7cL9T
                           cMmDwV/hWFKsbGBsj8xSCN/caEL2CWY/5XP2
                           sZM6QjBBLmukH30+w1z3h8PUP2o= )
)rfc";

// RFC 4035 B.7, Wildcard No Data Error: a.z.w.example. AAAA
constexpr const char* rfc4035_wildcard_no_data = R"rfc(
example.       3600 IN SOA ns1.example. bugs.x.w.example. (
                           1081539377
                           3600
                           300
                           3600000
                           3600
                           )
example.       3600 RRSIG  SOA 5 1 3600 20040509183619 (
                           20040409183619 38519 example.
                           ONx0k36rcjaxYtcNgq6iQnpNV5+drqYAsC9h
                           7TSJaHCqbhE67Sr6aH2xDUGcqQWu/n0UVzrF
                           vkgO9ebarZ0GWDKcuwlM6eNB5SiX2K74l5LW
                           DA7S/Un/IbtDq4Ay8NMNLQI7Dw7n4p8/rjkB
                           jV7j86HyQgM5e7+miRAz8V01b0I= )
x.y.w.example. 3600 NSEC   xx.example. MX RRSIG NSEC
x.y.w.example. 3600 RRSIG  NSEC 5 4 3600 20040509183619 (
                           20040409183619 38519 example.
                           OvE6WUzN2ziieJcvKPWbCAyXyP6ef8cr6Csp
                           ArVSTzKSquNwbezZmkU7E34o5lmb6CWSSSpg
                           xw098kNUFnHcQf/LzY2zqRomubrNQhJTiDTX
                           a0ArunJQCzPjOYq5t0SLjm6qp6McJI1AP5Vr
                           QoKqJDCLnoAlcPOPKAm/jJkn3jk= )
*.w.example.   3600 NSEC   x.w.example. MX RRSIG NSEC
*.w.example.   3600 RRSIG  NSEC 5 2 3600 20040509183619 (
                           20040409183619 38519 example.
                           r/mZnRC3I/VIcrelgIcteSxDhtsdlTDt8ng9
                           HSBlABOlzLxQtfgTnn8f+aOwJIAFe1Ee5RvU
                           5cVhQJNP5XpXMJHfyps8tVvfxSAXfahpYqtx
                           91gsmcV/1V9/bZAG55CefP9cM4Z9Y9NT9XQ8
                           s1InQ2UoIv6tJEaaKkP701j8OLA= )
)rfc";

// RFC 5155 Appendix A: the zone's keys (40430 signs, 12708 is the KSK)
constexpr const char* rfc5155_keys = R"rfc(
example. DNSKEY  256 3 7 AwEAAaetidLzsKWUt4swWR8yu0wPHPiUi8LU (
                          sAD0QPWU+wzt89epO6tHzkMBVDkC7qphQO2h
                          TY4hHn9npWFRw5BYubE= )
example. DNSKEY  257 3 7 AwEAAcUlFV1vhmqx6NSOUOq2R/dsR7Xm3upJ (
                          j7IommWSpJABVfW8Q0rOvXdM6kzt+TAu92L9
                          AbsUdblMFin8CVF3n4s= )
)rfc";

// RFC 5155 B.1, Name Error: a.c.x.w.example. A
constexpr const char* rfc5155_name_error = R"rfc(
example.       SOA     ns1.example. bugs.x.w.example. 1 3600 300 (
                       3600000 3600 )
example.       RRSIG   SOA 7 1 3600 20150420235959 20051021000000 (
                       40430 example.
                       Hu25UIyNPmvPIVBrldN+9Mlp9Zql39qaUd8i
                       q4ZLlYWfUUbbAS41pG+68z81q1xhkYAcEyHd
                       VI2LmKusbZsT0Q== )
0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example. NSEC3 1 1 12 aabbccdd (
                       2t7b4g4vsa5smi47k61mv5bv1a22bojr MX DNSKEY NS
                       SOA NSEC3PARAM RRSIG )
0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example. RRSIG NSEC3 7 2 3600 (
                       20150420235959 20051021000000 40430 example.
                       OSgWSm26B+cS+dDL8b5QrWr/dEWhtCsKlwKL
                       IBHYH6blRxK9rC0bMJPwQ4mLIuw85H2EY762
                       BOCXJZMnpuwhpA== )
b4um86eghhds6nea196smvmlo4ors995.example. NSEC3 1 1 12 aabbccdd (
                       gjeqe526plbf1g8mklp59enfd789njgi MX RRSIG )
b4um86eghhds6nea196smvmlo4ors995.example. RRSIG NSEC3 7 2 3600 (
                       20150420235959 20051021000000 40430 example.
                       ZkPG3M32lmoHM6pa3D6gZFGB/rhL//Bs3Omh
                       5u4m/CUiwtblEVOaAKKZd7S959OeiX43aLX3
                       pOv0TSTyiTxIZg== )
35mthgpgcu1qg68fab165klnsnk3dpvl.example. NSEC3 1 1 12 aabbccdd (
                       b4um86eghhds6nea196smvmlo4ors995 NS DS RRSIG )
35mthgpgcu1qg68fab165klnsnk3dpvl.example. RRSIG NSEC3 7 2 3600 (
                       20150420235959 20051021000000 40430 example.
                       g6jPUUpduAJKRljUsN8gB4UagAX0NxY9shwQ
                       Aynzo8EUWH+z6hEIBlUTPGj15eZll6VhQqgZ
                       XtAIR3chwgW+SA== )
)rfc";

// RFC 5155 B.2, No Data Error: ns1.example. MX
constexpr const char* rfc5155_no_data = R"rfc(
example.       SOA     ns1.example. bugs.x.w.example. 1 3600 300 (
                       3600000 3600 )
example.       RRSIG   SOA 7 1 3600 20150420235959 20051021000000 (
                       40430 example.
                       Hu25UIyNPmvPIVBrldN+9Mlp9Zql39qaUd8i
                       q4ZLlYWfUUbbAS41pG+68z81q1xhkYAcEyHd
                       VI2LmKusbZsT0Q== )
2t7b4g4vsa5smi47k61mv5bv1a22bojr.example. NSEC3 1 1 12 aabbccdd (
                       2vptu5timamqttgl4luu9kg21e0aor3s A RRSIG )
2t7b4g4vsa5smi47k61mv5bv1a22bojr.example. RRSIG NSEC3 7 2 3600 (
                       20150420235959 20051021000000 40430 example.
                       OmBvJ1Vgg1hCKMXHFiNeIYHK9XVW0iLDLwJN
                       4TFoNxZuP03gAXEI634YwOc4YBNITrj413iq
                       NI6mRk/r1dOSUw== )
)rfc";

// RFC 5155 B.2.1, No Data Error, Empty Non-Terminal: y.w.example. A
constexpr const char* rfc5155_empty_non_terminal = R"rfc(
example.       SOA     ns1.example. bugs.x.w.example. 1 3600 300 (
                       3600000 3600 )
example.       RRSIG   SOA 7 1 3600 20150420235959 20051021000000 (
                       40430 example.
                       Hu25UIyNPmvPIVBrldN+9Mlp9Zql39qaUd8i
                       q4ZLlYWfUUbbAS41pG+68z81q1xhkYAcEyHd
                       VI2LmKusbZsT0Q== )
ji6neoaepv8b5o6k4ev33abha8ht9fgc.example. NSEC3 1 1 12 aabbccdd (
                       k8udemvp1j2f7eg6jebps17vp3n8i58h )
ji6neoaepv8b5o6k4ev33abha8ht9fgc.example. RRSIG NSEC3 7 2 3600 (
                       20150420235959 20051021000000 40430 example.
                       gPkFp1s2QDQ6wQzcg1uSebZ61W33rUBDcTj7
                       2F3kQ490fEdp7k1BUIfbcZtPbX3YCpE+sIt0
                       MpzVSKfTwx4uYA== )
)rfc";

// RFC 5155 B.4, Wildcard Expansion: a.z.w.example. MX
constexpr const char* rfc5155_wildcard = R"rfc(
a.z.w.example. MX      1 ai.example.
a.z.w.example. RRSIG   MX 7 2 3600 20150420235959 20051021000000 (
                       40430 example.
                       CikebjQwGQPwijVcxgcZcSJKtfynugtlBiKb
                       9FcBTrmOoyQ4InoWVudhCWsh/URX3lc4WRUM
                       ivEBP6+4KS3ldA== )
example.       NS      ns1.example.
example.       NS      ns2.example.
example.       RRSIG   NS 7 1 3600 20150420235959 20051021000000 (
                       40430 example.
                       PVOgtMK1HHeSTau+HwDWC8Ts+6C8qtqd4pQJ
                       qOtdEVgg+MA+ai4fWDEhu3qHJyLcQ9tbD2vv
                       CnMXjtz6SyObxA== )
q04jkcevqvmu85r014c7dkba38o0ji5r.example. NSEC3 1 1 12 aabbccdd (
                       r53bq7cc2uvmubfu5ocmm6pers9tk9en A RRSIG )
q04jkcevqvmu85r014c7dkba38o0ji5r.example. RRSIG NSEC3 7 2 3600 (
                       20150420235959 20051021000000 40430 example.
                       hV5I89b+4FHJDATp09g4bbN0R1F845CaXpL3
                       ZxlMKimoPAyqletMlEWwLfFia7sdpSzn+ZlN
                       NlkxWcLsIlMmUg== )
ai.example.    A       192.0.2.9
ai.example.    RRSIG   A 7 2 3600 20150420235959 20051021000000 (
                       40430 example.
                       hVe+wKYMlObTRPhX0NL67GxeZfdxqr/QeR6F
                       tfdAj5+FgYxyzPEjIzvKWy00hWIl6wD3Vws+
                       rznEn8sQ64UdqA== )
ai.example.    AAAA    2001:db8:0:0:0:0:f00:baa9
ai.example.    RRSIG   AAAA 7 2 3600 20150420235959 20051021000000 (
                       40430 example.
                       LcdxKaCB5bGZwPDg+3JJ4O02zoMBrjxqlf6W
                       uaHQZZfTUpb9Nf2nxFGe2XRPfR5tpJT6GdRG
                       cHueLuXkMjBArQ== )
)rfc";

// RFC 5155 B.5, Wildcard No Data Error: a.z.w.example. AAAA
constexpr const char* rfc5155_wildcard_no_data = R"rfc(
example.       SOA     ns1.example. bugs.x.w.example. 1 3600 300 (
                       3600000 3600 )
example.       RRSIG   SOA 7 1 3600 20150420235959 20051021000000 (
                       40430 example.
                       Hu25UIyNPmvPIVBrldN+9Mlp9Zql39qaUd8i
                       q4ZLlYWfUUbbAS41pG+68z81q1xhkYAcEyHd
                       VI2LmKusbZsT0Q== )
k8udemvp1j2f7eg6jebps17vp3n8i58h.example. NSEC3 1 1 12 aabbccdd (
                       kohar7mbb8dc2ce8a9qvl8hon4k53uhi )
k8udemvp1j2f7eg6jebps17vp3n8i58h.example. RRSIG NSEC3 7 2 3600 (
                       20150420235959 20051021000000 40430 example.
                       FtXGbvF0+wf8iWkyo73enAuVx03klN+pILBK
                       S6qCcftVtfH4yVzsEZquJ27NHR7ruxJWDNMt
                       Otx7w9WfcIg62A== )
q04jkcevqvmu85r014c7dkba38o0ji5r.example. NSEC3 1 1 12 aabbccdd (
                       r53bq7cc2uvmubfu5ocmm6pers9tk9en A RRSIG )
q04jkcevqvmu85r014c7dkba38o0ji5r.example. RRSIG NSEC3 7 2 3600 (
                       20150420235959 20051021000000 40430 example.
                       hV5I89b+4FHJDATp09g4bbN0R1F845CaXpL3
                       ZxlMKimoPAyqletMlEWwLfFia7sdpSzn+ZlN
                       NlkxWcLsIlMmUg== )
r53bq7cc2uvmubfu5ocmm6pers9tk9en.example. NSEC3 1 1 12 aabbccdd (
                       t644ebqk9bibcna874givr6joj62mlhv MX RRSIG )
r53bq7cc2uvmubfu5ocmm6pers9tk9en.example. RRSIG NSEC3 7 2 3600 (
                       20150420235959 20051021000000 40430 example.
                       aupviViruXs4bDg9rCbezzBMf9h1ZlDvbW/C
                       ZFKulIGXXLj8B/fsDJarXVDA9bnUoRhEbKp+
                       HF1FWKW7RIJdtQ== )
)rfc";

// RFC 6605 6.1, P-256 Example
constexpr const char* rfc6605_p256 = R"rfc(
example.net. 3600 IN DNSKEY 257 3 13 (
        GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb
        krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA== )
example.net. 3600 IN DS 55648 13 2 (
        b4c8c1fe2e7477127b27115656ad6256f424625bf5c1
        e2770ce6d6e37df61d17 )
www.example.net. 3600 IN A 192.0.2.1
www.example.net. 3600 IN RRSIG A 13 3 3600 (
        20100909100439 20100812100439 55648 example.net.
        qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXA
        yGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw== )
)rfc";

// RFC 6605 6.2, P-384 Example
constexpr const char* rfc6605_p384 = R"rfc(
example.net. 3600 IN DNSKEY 257 3 14 (
        xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1
        w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8
        /uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40 )
example.net. 3600 IN DS 10771 14 4 (
        72d7b62976ce06438e9c0bf319013cf801f09ecc84b8
        d7e9495f27e305c6a9b0563a9b5f4d288405c3008a94
        6df983d6 )
www.example.net. 3600 IN A 192.0.2.1
www.example.net. 3600 IN RRSIG A 14 3 3600 (
        20100909102025 20100812102025 10771 example.net.
        /L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP
        95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuz
        WTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm )
)rfc";

// RFC 8080 6.1 and 6.2, the Ed25519 and Ed448 examples. The RRSIGs as printed lack their algorithm and nest a parenthesis
// ("RRSIG MX 3 3600 ( 1440021600 ..."); written here with the algorithm and the labels field 3 they were signed with
// (they verify with 3 alone), which is more than example.com.'s two labels.
constexpr const char* rfc8080 = R"rfc(
example.com. 3600 IN DNSKEY 257 3 15 (
             l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4= )
example.com. 3600 IN DS 3613 15 2 (
             3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79
             a304b )
example.com. 3600 IN MX 10 mail.example.com.
example.com. 3600 IN RRSIG MX 15 3 3600 (
             1440021600 1438207200 3613 example.com.
             Edk+IB9KNNWg0HAjm7FazXyrd5m3Rk8zNZbvNpAcM+eysqcUOMIjWoevFkj
             H5GaMWeG96GUVZu6ECKOQmemHDg== )
example.com. 3600 IN DNSKEY 257 3 15 (
             zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs= )
example.com. 3600 IN DS 35217 15 2 (
             401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c
             6614c )
example.com. 3600 IN RRSIG MX 15 3 3600 (
             1440021600 1438207200 35217 example.com.
             5LL2obmzdqjWI+Xto5eP5adXt/T5tMhasWvwcyW4L3SzfcRawOle9bodhC+
             oip9ayUGjY9T/rL4rN3bOuESGDA== )
example.com. 3600 IN DNSKEY 257 3 16 (
             3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx
             1FYYUcJKm1MDpJtIA )
example.com. 3600 IN DS 9713 16 2 (
             6ccf18d5bc5d7fc2fceb1d59d17321402f2aa8d368048db93dd811f5cb2
             b19c7 )
example.com. 3600 IN RRSIG MX 16 3 3600 (
             1440021600 1438207200 9713 example.com.
             Nmc0rgGKpr3GKYXcB1JmqqS4NYwhmechvJTqVzt3jR+Qy/lSLFoIk1L+9e3
             9GPL+5tVzDPN3f9kAwiu8KCuPPjtl227ayaCZtRKZuJax7n9NuYlZJIusX0
             SOIOKBGzG+yWYtz1/jjbzl5GGkWvREUCUA )
example.com. 3600 IN DNSKEY 257 3 16 (
             kkreGWoccSDmUBGAe7+zsbG6ZAFQp+syPmYUurBRQc3tDjeMCJcVMRDmgcN
             Lp5HlHAMy12VoISsA )
example.com. 3600 IN DS 38353 16 2 (
             645ff078b3568f5852b70cb60e8e696cc77b75bfaaffc118cf79cbda1ba
             28af4 )
example.com. 3600 IN RRSIG MX 16 3 3600 (
             1440021600 1438207200 38353 example.com.
             +JjANio/LIzp7osmMYE5XD3H/YES8kXs5Vb9H8MjPS8OAGZMD37+LsCIcjg
             5ivt0d4Om/UaqETEAsJjaYe56CEQP5lhRWuD2ivBqE0zfwJTyp4WqvpULbp
             vaukswvv/WNEFxzEYQEIm9+xDlXj4pMAMA )
)rfc";

// A record as the RFC prints it: owner (inherited when the line starts blank), type and its data in wire form.
struct printed
{
    std::string owner;
    uint16_t type{0};
    std::string rdata;
};

std::string name_wire(std::string_view text)
{
    std::string w;
    REQUIRE_MESSAGE(name_from_text(std::string(text), {}, w), text);
    return w;
}

void be16(std::string& s, uint32_t v)
{
    s += static_cast<char>(v >> 8);
    s += static_cast<char>(v);
}

void be32(std::string& s, uint32_t v)
{
    be16(s, v >> 16);
    be16(s, v & 0xFFFF);
}

// A signature time as RRSIG's text gives it: YYYYMMDDHHmmSS, or seconds.
uint32_t when(const std::string& t)
{
    if (t.size() != 14)
        return static_cast<uint32_t>(std::stoul(t));
    std::tm x{};
    x.tm_year = std::stoi(t.substr(0, 4)) - 1900;
    x.tm_mon = std::stoi(t.substr(4, 2)) - 1;
    x.tm_mday = std::stoi(t.substr(6, 2));
    x.tm_hour = std::stoi(t.substr(8, 2));
    x.tm_min = std::stoi(t.substr(10, 2));
    x.tm_sec = std::stoi(t.substr(12, 2));
    return static_cast<uint32_t>(timegm(&x));
}

std::string joined(const std::vector<std::string>& f, size_t from)
{
    std::string s;
    for (size_t i = from; i < f.size(); ++i)
        s += f[i];
    return s;
}

std::string from_hex(const std::string& h)
{
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out += static_cast<char>(std::stoi(h.substr(i, 2), nullptr, 16));
    return out;
}

std::string rdata_of(uint16_t t, const std::vector<std::string>& f)
{
    std::string rd;
    const auto num = [&](size_t i) { return static_cast<uint32_t>(std::stoul(f.at(i))); };
    switch (t)
    {
        case type::A:
        case type::AAAA:
        {
            uint8_t a[16];
            REQUIRE(::inet_pton(t == type::A ? AF_INET : AF_INET6, f.at(0).c_str(), a) == 1);
            rd.assign(reinterpret_cast<const char*>(a), t == type::A ? 4 : 16);
            break;
        }
        case type::NS:
            rd = name_wire(f.at(0));
            break;
        case type::MX:
            be16(rd, num(0));
            rd += name_wire(f.at(1));
            break;
        case type::SOA:
            rd = name_wire(f.at(0)) + name_wire(f.at(1));
            for (size_t i = 2; i < 7; ++i)
                be32(rd, num(i));
            break;
        case type::DNSKEY:
        {
            be16(rd, num(0));
            rd += static_cast<char>(num(1));
            rd += static_cast<char>(num(2));
            std::string key;
            REQUIRE(socketley::base64::decode(joined(f, 3), key));
            rd += key;
            break;
        }
        case type::DS:
            be16(rd, num(0));
            rd += static_cast<char>(num(1));
            rd += static_cast<char>(num(2));
            rd += from_hex(joined(f, 3));
            break;
        case type::RRSIG:
        {
            be16(rd, type_code(f.at(0)));
            rd += static_cast<char>(num(1));
            rd += static_cast<char>(num(2));
            be32(rd, num(3));
            be32(rd, when(f.at(4)));
            be32(rd, when(f.at(5)));
            be16(rd, num(6));
            rd += name_wire(f.at(7));
            std::string sig;
            REQUIRE(socketley::base64::decode(joined(f, 8), sig));
            rd += sig;
            break;
        }
        case type::NSEC:
        {
            rd = name_wire(f.at(0));
            std::vector<uint16_t> types;
            for (size_t i = 1; i < f.size(); ++i)
                types.push_back(type_code(f[i]));
            rd += type_bitmap(types);
            break;
        }
        case type::NSEC3:
        {
            rd += static_cast<char>(num(0));
            rd += static_cast<char>(num(1));
            be16(rd, num(2));
            const std::string salt = f.at(3) == "-" ? std::string() : from_hex(f.at(3));
            rd += static_cast<char>(salt.size());
            rd += salt;
            std::string next;
            std::string upper = f.at(4);
            REQUIRE(base32hex_decode(upper, next));
            rd += static_cast<char>(next.size());
            rd += next;
            std::vector<uint16_t> types;
            for (size_t i = 5; i < f.size(); ++i)
                types.push_back(type_code(f[i]));
            rd += type_bitmap(types);
            break;
        }
        default:
            break;
    }
    return rd;
}

// Every record of an RFC's text: comments dropped, a parenthesis's lines joined, TTL and class passed over.
std::vector<printed> records(std::string_view text)
{
    std::vector<std::string> logical;
    std::string cur;
    int depth = 0;
    size_t at = 0;
    while (at <= text.size())
    {
        const size_t nl = std::min(text.find('\n', at), text.size());
        std::string line(text.substr(at, nl - at));
        at = nl + 1;
        if (const size_t c = line.find(';'); c != std::string::npos)
            line.resize(c);
        if (depth == 0)
        {
            if (!cur.empty())
                logical.push_back(cur);
            cur = line;
        }
        else
            cur += " " + line;
        depth += static_cast<int>(std::count(line.begin(), line.end(), '(')) -
                 static_cast<int>(std::count(line.begin(), line.end(), ')'));
    }
    if (!cur.empty())
        logical.push_back(cur);
    std::vector<printed> out;
    std::string owner;
    for (std::string l : logical)
    {
        const bool inherits = !l.empty() && std::isspace(static_cast<unsigned char>(l[0]));
        for (char& c : l)
            if (c == '(' || c == ')')
                c = ' ';
        std::vector<std::string> tok;
        for (size_t i = 0; i < l.size();)
        {
            while (i < l.size() && std::isspace(static_cast<unsigned char>(l[i])))
                ++i;
            size_t j = i;
            while (j < l.size() && !std::isspace(static_cast<unsigned char>(l[j])))
                ++j;
            if (j > i)
                tok.push_back(l.substr(i, j - i));
            i = j;
        }
        if (tok.empty())
            continue;
        size_t i = 0;
        if (!inherits)
            owner = tok[i++];
        while (i < tok.size() && (tok[i] == "IN" || std::all_of(tok[i].begin(), tok[i].end(), ::isdigit)))
            ++i;
        REQUIRE(i < tok.size());
        printed p;
        p.owner = name_wire(owner);
        p.type = type_code(tok[i]);
        if (p.type == type::NSEC3PARAM || p.type == 0)
            continue;
        p.rdata = rdata_of(p.type, std::vector<std::string>(tok.begin() + static_cast<long>(i) + 1, tok.end()));
        out.push_back(std::move(p));
    }
    return out;
}

std::vector<std::string> all_of(const std::vector<printed>& rs, uint16_t t, std::string_view owner = {})
{
    std::vector<std::string> out;
    for (const auto& r : rs)
        if (r.type == t && (owner.empty() || r.owner == owner))
            out.push_back(r.rdata);
    return out;
}

// The RRSIGs over `covered` at `owner`.
std::vector<std::string> sigs_of(const std::vector<printed>& rs, std::string_view owner, uint16_t covered)
{
    std::vector<std::string> out;
    for (const auto& r : rs)
        if (r.type == type::RRSIG && r.owner == owner && r.rdata.size() >= 2 &&
            (static_cast<uint8_t>(r.rdata[0]) << 8 | static_cast<uint8_t>(r.rdata[1])) == covered)
            out.push_back(r.rdata);
    return out;
}

// validate_rrset over the set of `t` at `owner` in `rs`, by `keys` of `zone`, at `now`.
verdict check(const std::vector<printed>& rs, std::string_view owner_text, uint16_t t, const std::vector<std::string>& keys,
              std::string_view zone_text, uint32_t now, std::vector<std::string>* sigs_out = nullptr)
{
    const std::string owner = name_wire(owner_text), zone = name_wire(zone_text);
    const std::vector<std::string> data = all_of(rs, t, owner);
    std::vector<std::string> sigs = sigs_of(rs, owner, t);
    REQUIRE_MESSAGE(!data.empty(), owner_text);
    REQUIRE_MESSAGE(!sigs.empty(), owner_text);
    if (sigs_out)
        *sigs_out = sigs;
    validation_budget b;
    return validate_rrset(rrset_view{owner, t, rclass::IN, &data}, sigs, keys, zone, now, b);
}

verdict check_with(const std::vector<printed>& rs, std::string_view owner_text, uint16_t t, std::vector<std::string> sigs,
                   const std::vector<std::string>& keys, std::string_view zone_text, uint32_t now)
{
    const std::string owner = name_wire(owner_text), zone = name_wire(zone_text);
    const std::vector<std::string> data = all_of(rs, t, owner);
    validation_budget b;
    return validate_rrset(rrset_view{owner, t, rclass::IN, &data}, sigs, keys, zone, now, b);
}

std::vector<nsec3_record> nsec3s(const std::vector<printed>& rs)
{
    std::vector<nsec3_record> out;
    for (const auto& r : rs)
        if (r.type == type::NSEC3)
            out.push_back(nsec3_record{nsec3_owner_hash(r.owner), r.rdata});
    return out;
}

std::vector<proof_record> nsecs(const std::vector<printed>& rs)
{
    std::vector<proof_record> out;
    for (const auto& r : rs)
        if (r.type == type::NSEC)
            out.push_back(proof_record{type::NSEC, r.owner, r.rdata});
    return out;
}

// One byte of each signature changed: what verified must now fail.
std::vector<std::string> spoiled(std::vector<std::string> sigs)
{
    for (auto& s : sigs)
        s.back() = static_cast<char>(s.back() ^ 0x01);
    return sigs;
}

}   // namespace

TEST_CASE("validator, RFC 4035: Appendix A's keys and B's signed answers (RSA/SHA-1) verify in their window")
{
    const auto keys_rr = records(rfc4035_keys);
    const std::vector<std::string> keys = all_of(keys_rr, type::DNSKEY);
    REQUIRE(keys.size() == 2);
    dnskey_fields f;
    REQUIRE(parse_dnskey(keys[0], f));
    CHECK(f.tag == 38519);
    const uint32_t now = when("20040420000000");

    const auto answer = records(rfc4035_answer);
    std::vector<std::string> sigs;
    CHECK(check(answer, "x.w.example.", type::MX, keys, "example.", now, &sigs).state == security::secure);
    CHECK(check(answer, "example.", type::NS, keys, "example.", now).state == security::secure);
    CHECK(check(answer, "xx.example.", type::AAAA, keys, "example.", now).state == security::secure);
    // A byte of the signature changed, a day past its expiration, a day before its inception: bogus, and why.
    CHECK(check_with(answer, "x.w.example.", type::MX, spoiled(sigs), keys, "example.", now).state == security::bogus);
    const verdict late = check(answer, "x.w.example.", type::MX, keys, "example.", when("20040510183619") + 3600);
    CHECK(late.state == security::bogus);
    CHECK(late.ede == ede::signature_expired);
    const verdict early = check(answer, "x.w.example.", type::MX, keys, "example.", when("20040408183619") - 3600);
    CHECK(early.state == security::bogus);
    CHECK(early.ede == ede::signature_not_yet_valid);

    // The wildcard's expansion: secure, and said to be one, from the labels of its RRSIG.
    const auto wild = records(rfc4035_wildcard);
    const verdict w = check(wild, "a.z.w.example.", type::MX, keys, "example.", now);
    CHECK(w.state == security::secure);
    CHECK(w.wildcard);
    CHECK(w.wildcard_labels == 2);
    CHECK(check(wild, "x.y.w.example.", type::NSEC, keys, "example.", now).state == security::secure);
}

TEST_CASE("validator, RFC 4035: the NSEC proofs of B.2, B.3, B.6 and B.7 prove what each says, and no more")
{
    const auto keys = all_of(records(rfc4035_keys), type::DNSKEY);
    const uint32_t now = when("20040420000000");
    // Name error: ml.example. A, a span over it and one over *.example.
    const auto nx = records(rfc4035_name_error);
    CHECK(check(nx, "b.example.", type::NSEC, keys, "example.", now).state == security::secure);
    CHECK(nsec_deny(name_wire("ml.example."), type::A, false, false, nsecs(nx)));
    CHECK_FALSE(nsec_deny(name_wire("ml.example."), type::A, false, false, {nsecs(nx)[0]}));
    // No data: ns1.example. has A, not MX; nor is it a proof of its A.
    const auto nd = records(rfc4035_no_data);
    CHECK(check(nd, "ns1.example.", type::NSEC, keys, "example.", now).state == security::secure);
    CHECK(nsec_deny(name_wire("ns1.example."), type::MX, false, true, nsecs(nd)));
    CHECK_FALSE(nsec_deny(name_wire("ns1.example."), type::A, false, true, nsecs(nd)));
    // A wildcard's expansion: the span over a.z.w.example. alone.
    CHECK(nsec_deny(name_wire("a.z.w.example."), type::MX, true, true, nsecs(records(rfc4035_wildcard))));
    // Wildcard no data: the span over a.z.w.example. and *.w.example.'s own record without AAAA (RFC 4035 3.1.3.4).
    const auto wnd = records(rfc4035_wildcard_no_data);
    CHECK(check(wnd, "*.w.example.", type::NSEC, keys, "example.", now).state == security::secure);
    CHECK(nsec_deny(name_wire("a.z.w.example."), type::AAAA, false, true, nsecs(wnd)));
    CHECK_FALSE(nsec_deny(name_wire("a.z.w.example."), type::MX, false, true, nsecs(wnd)));
    CHECK_FALSE(nsec_deny(name_wire("a.z.w.example."), type::AAAA, false, false, nsecs(wnd)));
}

TEST_CASE("validator, RFC 5155: Appendix A's keys sign B's NSEC3 records, and the proofs of B.1 to B.5 hold")
{
    const auto keys = all_of(records(rfc5155_keys), type::DNSKEY);
    REQUIRE(keys.size() == 2);
    dnskey_fields f;
    REQUIRE(parse_dnskey(keys[0], f));
    CHECK(f.tag == 40430);
    REQUIRE(parse_dnskey(keys[1], f));
    CHECK(f.tag == 12708);
    const uint32_t now = when("20100101000000");
    const auto nx = records(rfc5155_name_error);
    CHECK(check(nx, "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.", type::NSEC3, keys, "example.", now).state ==
          security::secure);
    CHECK(check(nx, "b4um86eghhds6nea196smvmlo4ors995.example.", type::NSEC3, keys, "example.", now).state ==
          security::secure);
    CHECK(check(nx, "example.", type::SOA, keys, "example.", now).state == security::secure);

    validation_budget b;
    // B.1: a.c.x.w.example. does not exist -- the closest encloser x.w.example., next closer and wildcard covered.
    nsec3_denial d = nsec3_deny(name_wire("a.c.x.w.example."), type::A, false, false, -1, nsec3s(nx), b);
    CHECK(d.proven);
    CHECK(d.opt_out);   // the example zone's NSEC3 records all have the opt-out flag
    // Without the record over the wildcard the name error is not proven.
    auto two = nsec3s(nx);
    two.pop_back();
    CHECK_FALSE(nsec3_deny(name_wire("a.c.x.w.example."), type::A, false, false, -1, two, b).proven);
    // B.2: ns1.example. has no MX; it has an A.
    const auto nd_rr = records(rfc5155_no_data);
    const auto nd = nsec3s(nd_rr);
    CHECK(nsec3_deny(name_wire("ns1.example."), type::MX, false, true, -1, nd, b).proven);
    CHECK_FALSE(nsec3_deny(name_wire("ns1.example."), type::A, false, true, -1, nd, b).proven);
    // B.2.1: y.w.example. is an empty non-terminal.
    CHECK(nsec3_deny(name_wire("y.w.example."), type::A, false, true, -1, nsec3s(records(rfc5155_empty_non_terminal)), b)
              .proven);
    // B.4: a.z.w.example. MX from *.w.example. (2 labels): the next closer z.w.example. covered.
    const auto wild = records(rfc5155_wildcard);
    const verdict w = check(wild, "a.z.w.example.", type::MX, keys, "example.", now);
    CHECK(w.state == security::secure);
    CHECK(w.wildcard_labels == 2);
    const nsec3_denial wd = nsec3_deny(name_wire("a.z.w.example."), type::MX, true, true, 2, nsec3s(wild), b);
    CHECK(wd.proven);
    // The span over the next closer name is opt-out: the expansion is proven, but not secure (RFC 5155 9.2).
    CHECK(wd.opt_out);
    // B.5: a.z.w.example. AAAA -- the encloser w.example., the next closer covered, *.w.example. there without AAAA.
    const auto wnd_rr = records(rfc5155_wildcard_no_data);
    const auto wnd = nsec3s(wnd_rr);
    CHECK(nsec3_deny(name_wire("a.z.w.example."), type::AAAA, false, true, -1, wnd, b).proven);
    CHECK_FALSE(nsec3_deny(name_wire("a.z.w.example."), type::MX, false, true, -1, wnd, b).proven);
    CHECK_FALSE(nsec3_deny(name_wire("a.z.w.example."), type::AAAA, false, false, -1, wnd, b).proven);
    CHECK(b.hashes > 0);
}

TEST_CASE("validator, RFC 6605: the P-256 and P-384 examples -- DS, key and signature")
{
    for (const char* text : {rfc6605_p256, rfc6605_p384})
    {
        const auto rs = records(text);
        const auto keys = all_of(rs, type::DNSKEY);
        const auto ds = all_of(rs, type::DS);
        REQUIRE(keys.size() == 1);
        REQUIRE(ds.size() == 1);
        CHECK(ds_matches(name_wire("example.net."), keys[0], ds[0]) == 1);
        const uint32_t now = when("20100820000000");
        std::vector<std::string> sigs;
        CHECK(check(rs, "www.example.net.", type::A, keys, "example.net.", now, &sigs).state == security::secure);
        CHECK(check_with(rs, "www.example.net.", type::A, spoiled(sigs), keys, "example.net.", now).state ==
              security::bogus);
    }
}

TEST_CASE("validator, RFC 8080: the Ed25519 and Ed448 examples -- DS and key match, each signature verifies, and its "
          "labels field past the owner's is refused")
{
    const auto rs = records(rfc8080);
    const auto keys = all_of(rs, type::DNSKEY);
    const auto ds = all_of(rs, type::DS);
    const auto sigs = sigs_of(rs, name_wire("example.com."), type::MX);
    REQUIRE(keys.size() == 4);
    REQUIRE(ds.size() == 4);
    REQUIRE(sigs.size() == 4);
    const std::string owner = name_wire("example.com.");
    const std::vector<std::string> mx = all_of(rs, type::MX, owner);
    REQUIRE(mx.size() == 1);
    const uint32_t now = 1439000000;
    for (size_t i = 0; i < 4; ++i)
    {
        CAPTURE(i);
        CHECK(ds_matches(owner, keys[i], ds[i]) == 1);
        // RFC 4034 3.1.8.1: the RRSIG's fields before its signer's name and the signature, then the one record.
        rrsig_fields f;
        REQUIRE(parse_rrsig(sigs[i], f));
        std::string data(f.fields);
        data += owner;
        be16(data, type::MX);
        be16(data, rclass::IN);
        be32(data, f.original_ttl);
        be16(data, static_cast<uint16_t>(mx[0].size()));
        data += mx[0];
        const std::string key = keys[i].substr(4);
        const std::string sig(f.signature);
        CHECK(verify_signature(f.algorithm, key, data, sig) == 1);
        CHECK(verify_signature(f.algorithm, key, data, spoiled({sig})[0]) == 0);
        CHECK(verify_signature(f.algorithm, keys[i ^ 1].substr(4), data, sig) == 0);
        // Its labels field is 3 for a name of two: a signature that claims more labels than its owner has is not
        // taken (RFC 4035 5.3.1).
        validation_budget b;
        const verdict v = validate_rrset(rrset_view{owner, type::MX, rclass::IN, &mx}, {sigs[i]}, {keys[i]}, owner, now, b);
        CHECK(v.state == security::bogus);
    }
}

namespace
{
// An NSEC3 record's data, no salt and no iterations, for a span or a name of its own.
std::string nsec3_rdata(std::string_view next_hash, const std::vector<uint16_t>& types)
{
    std::string rd("\x01\x00\x00\x00\x00", 5);
    rd += static_cast<char>(next_hash.size());
    rd += next_hash;
    return rd + type_bitmap(types);
}

// The hash one below and one above, so a span of the two covers it alone.
std::string beside(std::string h, int by)
{
    for (size_t i = h.size(); i-- > 0;)
    {
        h[i] = static_cast<char>(static_cast<uint8_t>(h[i]) + by);
        if (static_cast<uint8_t>(h[i]) != (by > 0 ? 0x00 : 0xFF))
            break;
    }
    return h;
}
}   // namespace

TEST_CASE("validator, RFC 6840 4.1: a parent's record of a cut denies the cut's DS and no name of the child")
{
    // example.'s own NSEC of its delegation child.example.: NS, no SOA. A forger replays it for the child's names.
    const std::string child = name_wire("child.example."), www = name_wire("www.child.example.");
    const std::string cut_rd = name_wire("d.example.") + type_bitmap({type::NS, type::RRSIG, type::NSEC});
    const std::vector<proof_record> parent{proof_record{type::NSEC, child, cut_rd}};
    CHECK_FALSE(nsec_deny(www, type::A, false, false, parent));
    CHECK_FALSE(nsec_deny(www, type::A, false, true, parent));
    CHECK_FALSE(nsec_deny(www, type::A, true, true, parent));
    CHECK_FALSE(nsec_deny(child, type::A, false, true, parent));
    CHECK_FALSE(nsec_deny(child, type::MX, false, true, parent));
    // Its DS is the parent's to deny.
    CHECK(nsec_deny(child, type::DS, false, true, parent));
    // The child's own apex record, with its SOA, denies what the child lacks.
    const std::string apex_rd = name_wire("z.child.example.") + type_bitmap({type::NS, type::SOA, type::RRSIG, type::NSEC});
    const std::vector<proof_record> own{proof_record{type::NSEC, child, apex_rd}};
    CHECK(nsec_deny(child, type::MX, false, true, own));
    // But not the absence of its own DS, which the parent holds.
    CHECK_FALSE(nsec_deny(child, type::DS, false, true, own));
    CHECK(nsec_deny(www, type::A, false, false, own));
    // A DNAME's record says nothing of the names below it either.
    const std::string dname_rd = name_wire("d.example.") + type_bitmap({type::DNAME, type::RRSIG, type::NSEC});
    CHECK_FALSE(nsec_deny(www, type::A, false, false, {proof_record{type::NSEC, child, dname_rd}}));

    // The same through NSEC3: the cut's record as closest encloser, spans over the next closer name and the wildcard.
    validation_budget b;
    const std::string h_child = nsec3_hash(child, {}, 0), h_www = nsec3_hash(www, {}, 0),
                      h_wild = nsec3_hash(std::string("\x01*", 2) + child, {}, 0);
    const std::string over_www = nsec3_rdata(beside(h_www, 1), {type::A}),
                      over_wild = nsec3_rdata(beside(h_wild, 1), {type::A});
    const auto proof = [&](const std::string& encloser_rd) {
        return std::vector<nsec3_record>{nsec3_record{h_child, encloser_rd},
                                         nsec3_record{beside(h_www, -1), over_www},
                                         nsec3_record{beside(h_wild, -1), over_wild}};
    };
    const std::string n3_cut = nsec3_rdata(beside(h_child, 1), {type::NS, type::RRSIG});
    const std::string n3_apex = nsec3_rdata(beside(h_child, 1), {type::NS, type::SOA, type::RRSIG});
    const std::string n3_dname = nsec3_rdata(beside(h_child, 1), {type::DNAME, type::RRSIG});
    CHECK_FALSE(nsec3_deny(www, type::A, false, false, -1, proof(n3_cut), b).proven);
    CHECK_FALSE(nsec3_deny(www, type::A, false, false, -1, proof(n3_dname), b).proven);
    CHECK(nsec3_deny(www, type::A, false, false, -1, proof(n3_apex), b).proven);
    CHECK_FALSE(nsec3_deny(child, type::A, false, true, -1, proof(n3_cut), b).proven);
    CHECK(nsec3_deny(child, type::DS, false, true, -1, proof(n3_cut), b).proven);
    CHECK(nsec3_deny(child, type::MX, false, true, -1, proof(n3_apex), b).proven);
    CHECK_FALSE(nsec3_deny(child, type::DS, false, true, -1, proof(n3_apex), b).proven);
}

TEST_CASE("validator: a DS set and a key set of one tag cost the question's hashes, not a digest for every pair")
{
    // 60 keys that differ and share a tag (a byte up, its neighbour of the same weight down), 60 DS records that name
    // that tag with digests of nothing: 3,600 pairs, each a digest before the budget.
    const std::string zone = name_wire("many.example.");
    std::string base("\x01\x01\x03\x0d", 4);
    base += std::string(64, '\x40');
    std::vector<std::string> keys, ds;
    for (int i = 0; i < 60; ++i)
    {
        std::string k = base;
        const size_t at = 4 + 2 * static_cast<size_t>(i % 30);
        const int by = 1 + i / 30;
        k[at] = static_cast<char>(k[at] + by);
        k[at + 2] = static_cast<char>(k[at + 2] - by);
        keys.push_back(k);
    }
    for (size_t i = 1; i < keys.size(); ++i)
        REQUIRE(key_tag(keys[i]) == key_tag(keys[0]));
    const uint16_t tag = key_tag(keys[0]);
    for (int i = 0; i < 60; ++i)
    {
        std::string d;
        d += static_cast<char>(tag >> 8);
        d += static_cast<char>(tag);
        d += '\x0d';
        d += '\x02';
        d += std::string(32, static_cast<char>(i));
        ds.push_back(d);
    }
    validation_budget b;
    b.hashes = 100;
    const verdict v = validate_dnskeys(zone, keys, {}, ds, when("20040420000000"), b);
    CHECK(v.state == security::bogus);
    // The budget was spent and nothing went past it.
    CHECK(b.hashes == 0);
    // A set within its budget is judged as before: no key the DS names, so no chain.
    validation_budget roomy;
    const verdict w = validate_dnskeys(zone, {keys[0]}, {}, {ds[0]}, when("20040420000000"), roomy);
    CHECK(w.state == security::bogus);
    CHECK(w.ede == ede::dnskey_missing);
    CHECK(roomy.hashes == 1499);
}

TEST_CASE("validator: of a set's signatures the first eight are looked at")
{
    const auto keys = all_of(records(rfc4035_keys), type::DNSKEY);
    const uint32_t now = when("20040420000000");
    const auto answer = records(rfc4035_answer);
    std::vector<std::string> sigs;
    REQUIRE(check(answer, "x.w.example.", type::MX, keys, "example.", now, &sigs).state == security::secure);
    REQUIRE(sigs.size() == 1);
    // Copies of it that name a key the zone has not (the tag is bytes 16 and 17), in front of the one that holds.
    const auto padded = [&](int junk) {
        std::vector<std::string> out;
        for (int i = 0; i < junk; ++i)
        {
            std::string s = sigs[0];
            const char tag[2] = {static_cast<char>(sigs[0].at(16) ^ 0x55), static_cast<char>(i)};
            s.replace(16, 2, tag, 2);
            out.push_back(s);
        }
        out.push_back(sigs[0]);
        return out;
    };
    CHECK(check_with(answer, "x.w.example.", type::MX, padded(7), keys, "example.", now).state == security::secure);
    CHECK(check_with(answer, "x.w.example.", type::MX, padded(8), keys, "example.", now).state == security::bogus);
    CHECK(check_with(answer, "x.w.example.", type::MX, padded(500), keys, "example.", now).state == security::bogus);
}
