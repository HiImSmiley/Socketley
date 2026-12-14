#!/usr/bin/env bash
# Integration test: t-digests (TDIGEST.*) as Redis 8.12's bf module answers them.
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   THE CENTROIDS.  Values are sorted and merged as the reference merges them,
#   so every quantile, cdf, rank and trimmed mean is its answer to the last
#   bit, and a reading folds the unmerged values in as it does there (INFO
#   shows it), the followers folding theirs at the same moment.
#
#   THE ANSWERS THEMSELVES.  Every expected answer below was taken from a
#   Redis 8.12.2 with its bf module, command by command: the sizes, the error
#   texts word for word, the RESP3 forms.
#
#   WHAT OUTLIVES THE PROCESS.  A value is written to the dump and read back
#   after a restart, moved by DUMP/RESTORE, and replayed by a follower.
#
#   AND THE SHARDS.  The same answers on a cache of four shards.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"

echo "=== Integration: TDIGEST.* as Redis 8 answers it ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  SKIP: redis-cli required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); [ -n "${1:-}" ] && echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }

P=$((SL_PORT_BASE+50))
PS=$((SL_PORT_BASE+51))
PL=$((SL_PORT_BASE+56))
PF=$((SL_PORT_BASE+57))
WORK=$(mktemp -d)
daemon_isolate cacher8tdigest
trap 'daemon_stop 2>/dev/null || true; rm -rf "$WORK"' EXIT
daemon_start "$BIN"

wait_up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" PING 2>/dev/null | grep -q PONG && return 0; sleep 0.2; done; return 1; }

"$BIN" create cache rtd_c -p "$P" --persistent "$WORK/one.rdb" -s >/dev/null 2>&1
"$BIN" create cache rtd_s -p "$PS" --shards 4 --persistent "$WORK/four.rdb" -s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes up" "nothing answered PING on $P"
wait_up "$PS" || bad "the sharded cache comes up" "nothing answered PING on $PS"

CUR=$P
rc()  { redis-cli -p "$CUR" "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }
rc3() { redis-cli -p "$CUR" -3 "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }

# The whole of a value as its commands read it, to compare two copies.
state() { rc TDIGEST.INFO "$1"; rc TDIGEST.MIN "$1"; rc TDIGEST.MAX "$1"; }

# The reference's answers, asked again of whichever cache CUR names.
golden() {
    echo "--- digests and their readings ---"
    eq 'tdigest.create t' "$(rc tdigest.create t)" 'OK'
    eq 'tdigest.create t' "$(rc tdigest.create t)" 'ERR T-Digest: key already exists'
    eq 'tdigest.info t' "$(rc tdigest.info t)" 'Compression 100 Capacity 610 Merged nodes 0 Unmerged nodes 0 Merged weight 0 Unmerged weight 0 Observations 0 Total compressions 0 Memory usage 9840'
    eq 'type t' "$(rc type t)" 'TDIS-TYPE'
    eq 'object encoding t' "$(rc object encoding t)" 'raw'
    eq 'tdigest.min t' "$(rc tdigest.min t)" 'nan'
    eq 'tdigest.quantile t 0.5' "$(rc tdigest.quantile t 0.5)" 'nan'
    eq 'tdigest.rank t 1' "$(rc tdigest.rank t 1)" '-2'
    eq 'tdigest.byrank t 0' "$(rc tdigest.byrank t 0)" 'nan'
    eq 'tdigest.add t 1 2' "$(rc tdigest.add t 1 2)" 'OK'
    eq 'tdigest.info t' "$(rc tdigest.info t)" 'Compression 100 Capacity 610 Merged nodes 0 Unmerged nodes 2 Merged weight 0 Unmerged weight 2 Observations 2 Total compressions 0 Memory usage 9840'
    eq 'tdigest.quantile t 0.5' "$(rc tdigest.quantile t 0.5)" '2'
    eq 'tdigest.info t' "$(rc tdigest.info t)" 'Compression 100 Capacity 610 Merged nodes 2 Unmerged nodes 0 Merged weight 2 Unmerged weight 0 Observations 2 Total compressions 1 Memory usage 9840'
    eq 'tdigest.cdf t 0 1 1.5 2 3' "$(rc tdigest.cdf t 0 1 1.5 2 3)" '0 0.25 0.5 0.75 1'
    eq 'tdigest.create s compression 20' "$(rc tdigest.create s compression 20)" 'OK'
    eq 'tdigest.add s 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99' "$(rc tdigest.add s 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99)" 'OK'
    eq 'tdigest.add s 0.5 1.5 2.5 3.5 4.5 5.5 6.5 7.5 8.5 9.5 10.5 11.5 12.5 13.5 14.5 15.5 16.5 17.5 18.5 19.5 20.5 21.5 22.5 23.5 24.5 25.5 26.5 27.5 28.5 29.5 30.5 31.5 32.5 33.5 34.5 35.5 36.5 37.5 38.5 39.5 40.5 41.5 42.5 43.5 44.5 45.5 46.5 47.5 48.5 49.5' "$(rc tdigest.add s 0.5 1.5 2.5 3.5 4.5 5.5 6.5 7.5 8.5 9.5 10.5 11.5 12.5 13.5 14.5 15.5 16.5 17.5 18.5 19.5 20.5 21.5 22.5 23.5 24.5 25.5 26.5 27.5 28.5 29.5 30.5 31.5 32.5 33.5 34.5 35.5 36.5 37.5 38.5 39.5 40.5 41.5 42.5 43.5 44.5 45.5 46.5 47.5 48.5 49.5)" 'OK'
    eq 'tdigest.add s 1e3 -1e3 3.25 77.125 0.001 12345.678 -0.5 42 42 42' "$(rc tdigest.add s 1e3 -1e3 3.25 77.125 0.001 12345.678 -0.5 42 42 42)" 'OK'
    eq 'tdigest.info s' "$(rc tdigest.info s)" 'Compression 20 Capacity 130 Merged nodes 13 Unmerged nodes 31 Merged weight 129 Unmerged weight 31 Observations 160 Total compressions 1 Memory usage 2160'
    eq 'tdigest.min s' "$(rc tdigest.min s)" '-1000'
    eq 'tdigest.max s' "$(rc tdigest.max s)" '12345.678'
    eq 'tdigest.quantile s 0 0.01 0.1 0.25 0.5 0.75 0.9 0.99 1' "$(rc tdigest.quantile s 0 0.01 0.1 0.25 0.5 0.75 0.9 0.99 1)" '-1000 -0.5 5.75 17.82142857142857 42.40625000000001 62.533717105263165 85.6578947368421 1000 12345.678'
    eq 'tdigest.info s' "$(rc tdigest.info s)" 'Compression 20 Capacity 130 Merged nodes 15 Unmerged nodes 0 Merged weight 160 Unmerged weight 0 Observations 160 Total compressions 2 Memory usage 2160'
    eq 'tdigest.cdf s -1001 -1000 0 3.3 50 99.9 1000 2000' "$(rc tdigest.cdf s -1001 -1000 0 3.3 50 99.9 1000 2000)" '0 0.003125 0.01952773613193403 0.06645833333333333 0.668861797274276 0.9812597060454797 0.990625 0.99375'
    eq 'tdigest.rank s -1001 -1000 0 3.3 50 99.9 1000 2000' "$(rc tdigest.rank s -1001 -1000 0 3.3 50 99.9 1000 2000)" '-1 0 3 11 107 157 158 159'
    eq 'tdigest.revrank s -1001 -1000 0 3.3 50 99.9 1000 2000' "$(rc tdigest.revrank s -1001 -1000 0 3.3 50 99.9 1000 2000)" '160 159 157 149 53 3 1 1'
    eq 'tdigest.byrank s 0 1 50 100 158 159 160' "$(rc tdigest.byrank s 0 1 50 100 158 159 160)" '-1000 -0.5 22.866071428571423 47.76002358490566 1000 12345.678 inf'
    eq 'tdigest.byrevrank s 0 1 50 100 158 159 160' "$(rc tdigest.byrevrank s 0 1 50 100 158 159 160)" '12345.678 1000 51.91365131578947 28.5078125 -0.5 -1000 -inf'
    eq 'tdigest.trimmed_mean s 0.1 0.9' "$(rc tdigest.trimmed_mean s 0.1 0.9)" '39.6494140625'
    eq 'tdigest.trimmed_mean s 0 1' "$(rc tdigest.trimmed_mean s 0 1)" '117.1972125'
    eq 'tdigest.trimmed_mean s 0.25 0.75' "$(rc tdigest.trimmed_mean s 0.25 0.75)" '37.83125'
    echo "--- merges ---"
    eq 'tdigest.create {t}a' "$(rc tdigest.create {t}a)" 'OK'
    eq 'tdigest.add {t}a 1 2 3 4 5' "$(rc tdigest.add {t}a 1 2 3 4 5)" 'OK'
    eq 'tdigest.create {t}b compression 50' "$(rc tdigest.create {t}b compression 50)" 'OK'
    eq 'tdigest.add {t}b 10 20 30' "$(rc tdigest.add {t}b 10 20 30)" 'OK'
    eq 'tdigest.merge {t}m 2 {t}a {t}b' "$(rc tdigest.merge {t}m 2 {t}a {t}b)" 'OK'
    eq 'tdigest.info {t}m' "$(rc tdigest.info {t}m)" 'Compression 100 Capacity 610 Merged nodes 5 Unmerged nodes 3 Merged weight 5 Unmerged weight 3 Observations 8 Total compressions 1 Memory usage 9840'
    eq 'tdigest.quantile {t}m 0 0.5 1' "$(rc tdigest.quantile {t}m 0 0.5 1)" '1 5 30'
    eq 'tdigest.create {t}d compression 40' "$(rc tdigest.create {t}d compression 40)" 'OK'
    eq 'tdigest.add {t}d 100' "$(rc tdigest.add {t}d 100)" 'OK'
    eq 'tdigest.merge {t}d 1 {t}a' "$(rc tdigest.merge {t}d 1 {t}a)" 'OK'
    eq 'tdigest.info {t}d' "$(rc tdigest.info {t}d)" 'Compression 40 Capacity 250 Merged nodes 1 Unmerged nodes 5 Merged weight 1 Unmerged weight 5 Observations 6 Total compressions 1 Memory usage 4080'
    eq 'tdigest.merge {t}d 1 {t}a compression 30' "$(rc tdigest.merge {t}d 1 {t}a compression 30)" 'OK'
    eq 'tdigest.info {t}d' "$(rc tdigest.info {t}d)" 'Compression 30 Capacity 190 Merged nodes 6 Unmerged nodes 5 Merged weight 6 Unmerged weight 5 Observations 11 Total compressions 1 Memory usage 3120'
    eq 'tdigest.merge {t}d 1 {t}b override' "$(rc tdigest.merge {t}d 1 {t}b override)" 'OK'
    eq 'tdigest.info {t}d' "$(rc tdigest.info {t}d)" 'Compression 50 Capacity 310 Merged nodes 0 Unmerged nodes 3 Merged weight 0 Unmerged weight 3 Observations 3 Total compressions 0 Memory usage 5040'
    eq 'tdigest.merge {t}a 1 {t}a' "$(rc tdigest.merge {t}a 1 {t}a)" 'OK'
    eq 'tdigest.info {t}a' "$(rc tdigest.info {t}a)" 'Compression 100 Capacity 610 Merged nodes 5 Unmerged nodes 5 Merged weight 5 Unmerged weight 5 Observations 10 Total compressions 1 Memory usage 9840'
    eq 'tdigest.reset {t}a' "$(rc tdigest.reset {t}a)" 'OK'
    eq 'tdigest.info {t}a' "$(rc tdigest.info {t}a)" 'Compression 100 Capacity 610 Merged nodes 0 Unmerged nodes 0 Merged weight 0 Unmerged weight 0 Observations 0 Total compressions 0 Memory usage 9840'
    echo "--- refusals ---"
    eq 'tdigest.create t9 compression 0' "$(rc tdigest.create t9 compression 0)" 'ERR T-Digest: compression parameter needs to be a positive integer'
    eq 'tdigest.create t9 compression 1.5' "$(rc tdigest.create t9 compression 1.5)" 'ERR T-Digest: error parsing compression parameter'
    eq 'tdigest.create t9 compression 357913940' "$(rc tdigest.create t9 compression 357913940)" 'ERR T-Digest: allocation failed'
    eq 'tdigest.create t9 foo 5' "$(rc tdigest.create t9 foo 5)" 'ERR T-Digest: wrong keyword'
    eq 'tdigest.add nokey 1' "$(rc tdigest.add nokey 1)" 'ERR T-Digest: key does not exist'
    eq 'tdigest.add t 1 x 2' "$(rc tdigest.add t 1 x 2)" 'ERR T-Digest: error parsing val parameter'
    eq 'tdigest.add t 1 inf 2' "$(rc tdigest.add t 1 inf 2)" 'ERR T-Digest: val parameter needs to be a finite number'
    eq 'tdigest.quantile t 1.5' "$(rc tdigest.quantile t 1.5)" 'ERR T-Digest: quantile should be in [0,1]'
    eq 'tdigest.quantile t x' "$(rc tdigest.quantile t x)" 'ERR T-Digest: error parsing quantile'
    eq 'tdigest.cdf t x' "$(rc tdigest.cdf t x)" 'ERR T-Digest: error parsing cdf'
    eq 'tdigest.byrank t -1' "$(rc tdigest.byrank t -1)" 'ERR T-Digest: rank needs to be non negative'
    eq 'tdigest.trimmed_mean t 0.9 0.1' "$(rc tdigest.trimmed_mean t 0.9 0.1)" 'ERR T-Digest: low_cut_percentile should be lower than high_cut_percentile'
    eq 'tdigest.trimmed_mean t 0.1 1.5' "$(rc tdigest.trimmed_mean t 0.1 1.5)" 'ERR T-Digest: low_cut_percentile and high_cut_percentile should be in [0,1]'
    eq 'tdigest.merge {t}d 0 {t}a' "$(rc tdigest.merge {t}d 0 {t}a)" 'ERR T-Digest: numkeys needs to be a positive integer'
    eq 'tdigest.merge {t}d 1 {t}a foo' "$(rc tdigest.merge {t}d 1 {t}a foo)" 'ERR T-Digest: wrong keyword'
    eq 'tdigest.merge {t}d 1 {t}nokey' "$(rc tdigest.merge {t}d 1 {t}nokey)" 'ERR T-Digest: key does not exist'
    eq 'set s2 v' "$(rc set s2 v)" 'OK'
    eq 'tdigest.create s2' "$(rc tdigest.create s2)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
    eq 'tdigest.min s2' "$(rc tdigest.min s2)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
    echo "--- merge options and out-of-range numbers ---"
    eq 'tdigest.create {r}a' "$(rc tdigest.create {r}a)" 'OK'
    eq 'tdigest.add {r}a 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202 203 204 205 206 207 208 209 210 211 212 213 214 215 216 217 218 219 220 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 245 246 247 248 249 250 251 252 253 254 255 256 257 258 259 260 261 262 263 264 265 266 267 268 269 270 271 272 273 274 275 276 277 278 279 280 281 282 283 284 285 286 287 288 289 290 291 292 293 294 295 296 297 298 299 300 301 302 303 304 305 306 307 308 309 310 311 312 313 314 315 316 317 318 319 320 321 322 323 324 325 326 327 328 329 330 331 332 333 334 335 336 337 338 339 340 341 342 343 344 345 346 347 348 349 350 351 352 353 354 355 356 357 358 359 360 361 362 363 364 365 366 367 368 369 370 371 372 373 374 375 376 377 378 379 380 381 382 383 384 385 386 387 388 389 390 391 392 393 394 395 396 397 398 399 400 401 402 403 404 405 406 407 408 409 410 411 412 413 414 415 416 417 418 419 420 421 422 423 424 425 426 427 428 429 430 431 432 433 434 435 436 437 438 439 440 441 442 443 444 445 446 447 448 449 450 451 452 453 454 455 456 457 458 459 460 461 462 463 464 465 466 467 468 469 470 471 472 473 474 475 476 477 478 479 480 481 482 483 484 485 486 487 488 489 490 491 492 493 494 495 496 497 498 499 500 501 502 503 504 505 506 507 508 509 510 511 512 513 514 515 516 517 518 519 520 521 522 523 524 525 526 527 528 529 530 531 532 533 534 535 536 537 538 539 540 541 542 543 544 545 546 547 548 549 550 551 552 553 554 555 556 557 558 559 560 561 562 563 564 565 566 567 568 569 570 571 572 573 574 575 576 577 578 579 580 581 582 583 584 585 586 587 588 589 590 591 592 593 594 595 596 597 598 599 600 601 602 603 604 605 606 607 608 609 610 611 612 613 614 615 616 617 618 619 620 621 622 623 624 625 626 627 628 629 630 631 632 633 634 635 636 637 638 639 640 641 642 643 644 645 646 647 648 649 650 651 652 653 654 655 656 657 658 659 660 661 662 663 664 665 666 667 668 669 670 671 672 673 674 675 676 677 678 679 680 681 682 683 684 685 686 687 688 689 690 691 692 693 694 695 696 697 698 699 700 701 702 703 704 705 706 707 708 709 710 711 712 713 714 715 716 717 718 719 720 721 722 723 724 725 726 727 728 729 730 731 732 733 734 735 736 737 738 739 740 741 742 743 744 745 746 747 748 749 750 751 752 753 754 755 756 757 758 759 760 761 762 763 764 765 766 767 768 769 770 771 772 773 774 775 776 777 778 779 780 781 782 783 784 785 786 787 788 789 790 791 792 793 794 795 796 797 798 799 800 801 802 803 804 805 806 807 808 809 810 811 812 813 814 815 816 817 818 819 820 821 822 823 824 825 826 827 828 829 830 831 832 833 834 835 836 837 838 839 840 841 842 843 844 845 846 847 848 849 850 851 852 853 854 855 856 857 858 859 860 861 862 863 864 865 866 867 868 869 870 871 872 873 874 875 876 877 878 879 880 881 882 883 884 885 886 887 888 889 890 891 892 893 894 895 896 897 898 899 900 901 902 903 904 905 906 907 908 909 910 911 912 913 914 915 916 917 918 919 920 921 922 923 924 925 926 927 928 929 930 931 932 933 934 935 936 937 938 939 940 941 942 943 944 945 946 947 948 949 950 951 952 953 954 955 956 957 958 959 960 961 962 963 964 965 966 967 968 969 970 971 972 973 974 975 976 977 978 979 980 981 982 983 984 985 986 987 988 989 990 991 992 993 994 995 996 997 998 999' "$(rc tdigest.add {r}a 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202 203 204 205 206 207 208 209 210 211 212 213 214 215 216 217 218 219 220 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 245 246 247 248 249 250 251 252 253 254 255 256 257 258 259 260 261 262 263 264 265 266 267 268 269 270 271 272 273 274 275 276 277 278 279 280 281 282 283 284 285 286 287 288 289 290 291 292 293 294 295 296 297 298 299 300 301 302 303 304 305 306 307 308 309 310 311 312 313 314 315 316 317 318 319 320 321 322 323 324 325 326 327 328 329 330 331 332 333 334 335 336 337 338 339 340 341 342 343 344 345 346 347 348 349 350 351 352 353 354 355 356 357 358 359 360 361 362 363 364 365 366 367 368 369 370 371 372 373 374 375 376 377 378 379 380 381 382 383 384 385 386 387 388 389 390 391 392 393 394 395 396 397 398 399 400 401 402 403 404 405 406 407 408 409 410 411 412 413 414 415 416 417 418 419 420 421 422 423 424 425 426 427 428 429 430 431 432 433 434 435 436 437 438 439 440 441 442 443 444 445 446 447 448 449 450 451 452 453 454 455 456 457 458 459 460 461 462 463 464 465 466 467 468 469 470 471 472 473 474 475 476 477 478 479 480 481 482 483 484 485 486 487 488 489 490 491 492 493 494 495 496 497 498 499 500 501 502 503 504 505 506 507 508 509 510 511 512 513 514 515 516 517 518 519 520 521 522 523 524 525 526 527 528 529 530 531 532 533 534 535 536 537 538 539 540 541 542 543 544 545 546 547 548 549 550 551 552 553 554 555 556 557 558 559 560 561 562 563 564 565 566 567 568 569 570 571 572 573 574 575 576 577 578 579 580 581 582 583 584 585 586 587 588 589 590 591 592 593 594 595 596 597 598 599 600 601 602 603 604 605 606 607 608 609 610 611 612 613 614 615 616 617 618 619 620 621 622 623 624 625 626 627 628 629 630 631 632 633 634 635 636 637 638 639 640 641 642 643 644 645 646 647 648 649 650 651 652 653 654 655 656 657 658 659 660 661 662 663 664 665 666 667 668 669 670 671 672 673 674 675 676 677 678 679 680 681 682 683 684 685 686 687 688 689 690 691 692 693 694 695 696 697 698 699 700 701 702 703 704 705 706 707 708 709 710 711 712 713 714 715 716 717 718 719 720 721 722 723 724 725 726 727 728 729 730 731 732 733 734 735 736 737 738 739 740 741 742 743 744 745 746 747 748 749 750 751 752 753 754 755 756 757 758 759 760 761 762 763 764 765 766 767 768 769 770 771 772 773 774 775 776 777 778 779 780 781 782 783 784 785 786 787 788 789 790 791 792 793 794 795 796 797 798 799 800 801 802 803 804 805 806 807 808 809 810 811 812 813 814 815 816 817 818 819 820 821 822 823 824 825 826 827 828 829 830 831 832 833 834 835 836 837 838 839 840 841 842 843 844 845 846 847 848 849 850 851 852 853 854 855 856 857 858 859 860 861 862 863 864 865 866 867 868 869 870 871 872 873 874 875 876 877 878 879 880 881 882 883 884 885 886 887 888 889 890 891 892 893 894 895 896 897 898 899 900 901 902 903 904 905 906 907 908 909 910 911 912 913 914 915 916 917 918 919 920 921 922 923 924 925 926 927 928 929 930 931 932 933 934 935 936 937 938 939 940 941 942 943 944 945 946 947 948 949 950 951 952 953 954 955 956 957 958 959 960 961 962 963 964 965 966 967 968 969 970 971 972 973 974 975 976 977 978 979 980 981 982 983 984 985 986 987 988 989 990 991 992 993 994 995 996 997 998 999)" 'OK'
    eq 'tdigest.revrank {r}a 999 484 121 767 0' "$(rc tdigest.revrank {r}a 999 484 121 767 0)" '0 515 878 232 999'
    eq 'tdigest.rank {r}a 999 484 0' "$(rc tdigest.rank {r}a 999 484 0)" '999 484 0'
    eq 'tdigest.merge {r}d 1 {r}a foo' "$(rc tdigest.merge {r}d 1 {r}a foo)" 'ERR T-Digest: wrong keyword'
    eq 'tdigest.merge {r}d 1 {r}a foo bar' "$(rc tdigest.merge {r}d 1 {r}a foo bar)" 'ERR T-Digest: wrong keyword'
    eq 'tdigest.merge {r}d 1 {r}a foo compression 5' "$(rc tdigest.merge {r}d 1 {r}a foo compression 5)" 'OK'
    eq 'tdigest.info {r}d' "$(rc tdigest.info {r}d)" 'Compression 5 Capacity 40 Merged nodes 8 Unmerged nodes 3 Merged weight 997 Unmerged weight 3 Observations 1000 Total compressions 1 Memory usage 720'
    eq 'tdigest.merge {r}d 1 {r}a compression 15 compression 9 override' "$(rc tdigest.merge {r}d 1 {r}a compression 15 compression 9 override)" 'OK'
    eq 'tdigest.info {r}d' "$(rc tdigest.info {r}d)" 'Compression 15 Capacity 100 Merged nodes 0 Unmerged nodes 42 Merged weight 0 Unmerged weight 1000 Observations 1000 Total compressions 0 Memory usage 1680'
    eq 'tdigest.merge {r}d 1 {r}a override compression' "$(rc tdigest.merge {r}d 1 {r}a override compression)" 'ERR wrong number of arguments for '"'"'tdigest.merge'"'"' command'
    eq 'tdigest.merge {r}d 1 {r}a override compression x' "$(rc tdigest.merge {r}d 1 {r}a override compression x)" 'ERR T-Digest: error parsing compression parameter'
    eq 'tdigest.merge {r}d 1 {r}a override 5' "$(rc tdigest.merge {r}d 1 {r}a override 5)" 'OK'
    eq 'tdigest.info {r}d' "$(rc tdigest.info {r}d)" 'Compression 100 Capacity 610 Merged nodes 0 Unmerged nodes 42 Merged weight 0 Unmerged weight 1000 Observations 1000 Total compressions 0 Memory usage 9840'
    eq 'tdigest.add {r}a 1e309' "$(rc tdigest.add {r}a 1e309)" 'ERR T-Digest: error parsing val parameter'
    eq 'tdigest.add {r}a 1e-400' "$(rc tdigest.add {r}a 1e-400)" 'ERR T-Digest: error parsing val parameter'
    eq 'tdigest.add {r}a 1e-310' "$(rc tdigest.add {r}a 1e-310)" 'OK'
    eq 'tdigest.add {r}a inf' "$(rc tdigest.add {r}a inf)" 'ERR T-Digest: val parameter needs to be a finite number'
    eq 'tdigest.cdf {r}a 1e309' "$(rc tdigest.cdf {r}a 1e309)" 'ERR T-Digest: error parsing cdf'
    eq 'tdigest.cdf {r}a inf' "$(rc tdigest.cdf {r}a inf)" '1'
    eq 'tdigest.quantile {r}a 1e-400' "$(rc tdigest.quantile {r}a 1e-400)" 'ERR T-Digest: error parsing quantile'
    echo "--- interpolation held between its two points ---"
    eq 'tdigest.create {f}z compression 1' "$(rc tdigest.create {f}z compression 1)" 'OK'
    eq 'tdigest.add {f}z 2.42843e-319 -5.263087961669754e+20 2.870247466750657e+222 1.63975e-319 8.1086e-320' "$(rc tdigest.add {f}z 2.42843e-319 -5.263087961669754e+20 2.870247466750657e+222 1.63975e-319 8.1086e-320)" 'OK'
    eq 'tdigest.quantile {f}z 0 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 0.9 1' "$(rc tdigest.quantile {f}z 0 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 0.9 1)" '-526308796166975400000 -526308796166975400000 -526308796166975400000 -350872530777983600000 -175436265388991800000 1.6263e-319 9.567491555835523e+221 1.9134983111671045e+222 2.870247466750657e+222 2.870247466750657e+222 2.870247466750657e+222'
    echo "--- RESP3 ---"
    eq 'RESP3 tdigest.info t' "$(rc3 tdigest.info t)" 'Compression 100 Capacity 610 Merged nodes 2 Unmerged nodes 0 Merged weight 2 Unmerged weight 0 Observations 2 Total compressions 1 Memory usage 9840'
    eq 'RESP3 tdigest.quantile s 0.1 0.5' "$(rc3 tdigest.quantile s 0.1 0.5)" '5.75 42.40625000000001'
    eq 'RESP3 tdigest.min s' "$(rc3 tdigest.min s)" '-1000'
    eq 'RESP3 tdigest.rank s 50' "$(rc3 tdigest.rank s 50)" '107'
}

echo "=== one shard ==="
redis-cli -p "$P" FLUSHALL >/dev/null 2>&1
golden

echo "=== four shards ==="
CUR=$PS
redis-cli -p "$PS" FLUSHALL >/dev/null 2>&1
golden

echo "=== DUMP and RESTORE ==="
CUR=$P
rc TDIGEST.CREATE keep COMPRESSION 30 >/dev/null; for i in $(seq 1 40); do rc TDIGEST.ADD keep $(seq -f "%g.$i" 1 9) >/dev/null; done
python3 - "$P" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10); buf = b""
def cmd(*parts):
    global buf
    s.sendall(b"*%d\r\n" % len(parts) + b"".join(b"$%d\r\n%s\r\n" % (len(p), p) for p in parts))
    while b"\r\n" not in buf: buf += s.recv(1 << 20)
    line, _, buf = buf.partition(b"\r\n")
    if line[:1] != b"$": return line
    n = int(line[1:])
    if n < 0: return None
    while len(buf) < n + 2: buf += s.recv(1 << 20)
    v, buf = buf[:n], buf[n + 2:]
    return v
dumped = cmd(b"DUMP", b"keep")
if dumped is not None: cmd(b"RESTORE", b"keep2", b"0", dumped)
PY
eq "RESTORE brings the value back whole" "$(state keep2)" "$(state keep)"
eq "as its type" "$(rc TYPE keep2)" "TDIS-TYPE"

echo "=== a follower replays the leader ==="
"$BIN" create cache rtd_l -p "$PL" -s >/dev/null 2>&1
wait_up "$PL" || bad "the leader comes up" "nothing on $PL"
"$BIN" create cache rtd_f -p "$PF" --replicate "127.0.0.1:$PL" -s >/dev/null 2>&1
wait_up "$PF" || bad "the follower comes up" "nothing on $PF"
CUR=$PL
# A reading on the leader folds the unmerged values in, and the follower must fold its own at the same point.
rc TDIGEST.CREATE keep COMPRESSION 30 >/dev/null
for i in $(seq 1 40); do rc TDIGEST.ADD keep $(seq -f "%g.$i" 1 9) >/dev/null; [ $((i % 7)) -eq 0 ] && rc TDIGEST.QUANTILE keep 0.5 >/dev/null; done
rc TDIGEST.CDF keep 3 >/dev/null
rc TDIGEST.ADD keep 100 200 >/dev/null
WANT=$(state keep)
CUR=$PF
GOT=""
for _ in $(seq 1 50); do GOT=$(state keep); [ "$GOT" = "$WANT" ] && break; sleep 0.2; done
eq "the follower holds the leader's value" "$GOT" "$WANT"
# A reading on the follower leaves its digest as the leader's word made it.
rc TDIGEST.ADD keep 1 2 3 >/dev/null 2>&1
CUR=$PL; rc TDIGEST.ADD keep 7 8 9 >/dev/null; WANT=$(state keep)
CUR=$PF; rc TDIGEST.QUANTILE keep 0.3 >/dev/null
for _ in $(seq 1 50); do GOT=$(state keep); [ "$GOT" = "$WANT" ] && break; sleep 0.2; done
eq "a follower's own reading does not fold its digest" "$GOT" "$WANT"

echo "=== a restart reads the values back ==="
CUR=$P
BEFORE=$(state keep)
CUR=$PS
rc TDIGEST.CREATE keep COMPRESSION 30 >/dev/null; for i in $(seq 1 40); do rc TDIGEST.ADD keep $(seq -f "%g.$i" 1 9) >/dev/null; done
BEFORE_S=$(state keep)
"$BIN" stop rtd_c >/dev/null 2>&1; "$BIN" stop rtd_s >/dev/null 2>&1; sleep 1.5
"$BIN" start rtd_c >/dev/null 2>&1; "$BIN" start rtd_s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes back" "nothing on $P"
wait_up "$PS" || bad "the sharded cache comes back" "nothing on $PS"
# Redis keeps a t-digest merged in its RDB, so a restart reads back the merged form, as redis-server 8.12.2 does after
# DEBUG RELOAD: the same observations, 19 merged nodes, a second compression.
RELOADED='Compression 30 Capacity 190 Merged nodes 19 Unmerged nodes 0 Merged weight 360 Unmerged weight 0 Observations 360 Total compressions 2 Memory usage 31201.19.9'
eq "the values held unmerged nodes before" "$(grep -o 'Unmerged nodes [0-9]*' <<<"$BEFORE_S")" "Unmerged nodes 171"
CUR=$P
eq "a value survives a restart, merged as Redis's RDB keeps it" "$(state keep)" "$RELOADED"
CUR=$PS
eq "and on four shards" "$(state keep)" "$RELOADED"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
