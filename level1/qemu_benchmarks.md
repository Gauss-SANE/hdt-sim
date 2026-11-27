# Speed Evaluation
## Key Encapsulation Schemes
| scheme | implementation | key generation [cycles] | encapsulation [cycles] | decapsulation [cycles] |
| ------ | -------------- | ----------------------- | ---------------------- | ---------------------- |
| ml-kem-512 (1 executions) | clean | AVG: 541,957 <br /> MIN: 541,957 <br /> MAX: 541,957 | AVG: 195,536 <br /> MIN: 195,536 <br /> MAX: 195,536 | AVG: 180,066 <br /> MIN: 180,066 <br /> MAX: 180,066 |
| ml-kem-512 (1 executions) | m4fspeed | AVG: 751,835 <br /> MIN: 751,835 <br /> MAX: 751,835 | AVG: 140,580 <br /> MIN: 140,580 <br /> MAX: 140,580 | AVG: 138,901 <br /> MIN: 138,901 <br /> MAX: 138,901 |
| ml-kem-512 (1 executions) | m4fstack | AVG: 852,966 <br /> MIN: 852,966 <br /> MAX: 852,966 | AVG: 209,280 <br /> MIN: 209,280 <br /> MAX: 209,280 | AVG: 169,189 <br /> MIN: 169,189 <br /> MAX: 169,189 |
| ml-kem-768 (1 executions) | clean | AVG: 609,714 <br /> MIN: 609,714 <br /> MAX: 609,714 | AVG: 201,177 <br /> MIN: 201,177 <br /> MAX: 201,177 | AVG: 244,548 <br /> MIN: 244,548 <br /> MAX: 244,548 |
| ml-kem-768 (1 executions) | m4fspeed | AVG: 959,503 <br /> MIN: 959,503 <br /> MAX: 959,503 | AVG: 146,111 <br /> MIN: 146,111 <br /> MAX: 146,111 | AVG: 142,032 <br /> MIN: 142,032 <br /> MAX: 142,032 |
| ml-kem-768 (1 executions) | m4fstack | AVG: 779,930 <br /> MIN: 779,930 <br /> MAX: 779,930 | AVG: 168,173 <br /> MIN: 168,173 <br /> MAX: 168,173 | AVG: 177,576 <br /> MIN: 177,576 <br /> MAX: 177,576 |
## Signature Schemes
| scheme | implementation | key generation [cycles] | sign [cycles] | verify [cycles] |
| ------ | -------------- | ----------------------- | ------------- | --------------- |
| ml-dsa-44 (1 executions) | clean | AVG: 823,865 <br /> MIN: 823,865 <br /> MAX: 823,865 | AVG: 1,487,566 <br /> MIN: 1,487,566 <br /> MAX: 1,487,566 | AVG: 247,683 <br /> MIN: 247,683 <br /> MAX: 247,683 |
| ml-dsa-44 (1 executions) | m4f | AVG: 815,777 <br /> MIN: 815,777 <br /> MAX: 815,777 | AVG: 843,219 <br /> MIN: 843,219 <br /> MAX: 843,219 | AVG: 152,465 <br /> MIN: 152,465 <br /> MAX: 152,465 |
| ml-dsa-44 (1 executions) | m4fstack | AVG: 601,560 <br /> MIN: 601,560 <br /> MAX: 601,560 | AVG: 1,834,559 <br /> MIN: 1,834,559 <br /> MAX: 1,834,559 | AVG: 243,788 <br /> MIN: 243,788 <br /> MAX: 243,788 |
| ml-dsa-65 (1 executions) | clean | AVG: 868,775 <br /> MIN: 868,775 <br /> MAX: 868,775 | AVG: 409,637 <br /> MIN: 409,637 <br /> MAX: 409,637 | AVG: 192,476 <br /> MIN: 192,476 <br /> MAX: 192,476 |
| ml-dsa-65 (1 executions) | m4f | AVG: 839,675 <br /> MIN: 839,675 <br /> MAX: 839,675 | AVG: 473,993 <br /> MIN: 473,993 <br /> MAX: 473,993 | AVG: 164,854 <br /> MIN: 164,854 <br /> MAX: 164,854 |
| ml-dsa-65 (1 executions) | m4fstack | AVG: 656,207 <br /> MIN: 656,207 <br /> MAX: 656,207 | AVG: 723,931 <br /> MIN: 723,931 <br /> MAX: 723,931 | AVG: 295,328 <br /> MIN: 295,328 <br /> MAX: 295,328 |
# Memory Evaluation
## Key Encapsulation Schemes
| Scheme | Implementation | Key Generation [bytes] | Encapsulation [bytes] | Decapsulation [bytes] |
| ------ | -------------- | ---------------------- | --------------------- | --------------------- |
| ml-kem-512 | clean | 6,152 | 8,784 | 9,560 |
| ml-kem-512 | m4fspeed | 4,372 | 5,436 | 5,412 |
| ml-kem-512 | m4fstack | 2,300 | 2,348 | 2,332 |
| ml-kem-768 | clean | 10,248 | 13,384 | 14,480 |
| ml-kem-768 | m4fspeed | 5,396 | 6,468 | 6,452 |
| ml-kem-768 | m4fstack | 2,820 | 2,860 | 2,844 |
## Signature Schemes
| Scheme | Implementation | Key Generation [bytes] | Sign [bytes] | Verify [bytes] |
| ------ | -------------- | ---------------------- | ------------ | -------------- |
| ml-dsa-44 | clean | 38,304 | 51,976 | 36,200 |
| ml-dsa-44 | m4f | 38,296 | 44,816 | 8,912 |
| ml-dsa-44 | m4fstack | 4,408 | 5,080 | 2,712 |
| ml-dsa-65 | clean | 60,832 | 79,624 | 57,736 |
| ml-dsa-65 | m4f | 60,824 | 68,872 | 9,888 |
| ml-dsa-65 | m4fstack | 4,408 | 6,616 | 2,712 |
# Hashing Evaluation
## Key Encapsulation Schemes
| Scheme | Implementation | Key Generation [%] | Encapsulation [%] | Decapsulation [%] |
| ------ | -------------- | ------------------ | ----------------- | ----------------- |
| ml-kem-512 | clean | 65.5% | 10.1% | 17.5% |
| ml-kem-512 | m4fspeed | 53.4% | 13.8% | 17.4% |
| ml-kem-512 | m4fstack | 55.3% | 15.3% | 17.6% |
| ml-kem-768 | clean | 68.5% | 13.6% | 17.9% |
| ml-kem-768 | m4fspeed | 51.3% | 17.1% | 19.0% |
| ml-kem-768 | m4fstack | 50.8% | 17.5% | 20.7% |
## Signature Schemes
| Scheme | Implementation | Key Generation [%] | Sign [%] | Verify [%] |
| ------ | -------------- | ------------------ | -------- | ---------- |
| ml-dsa-44 | clean | 100.0% | 12.0% | 22.0% |
| ml-dsa-44 | m4f | 45.0% | 27.2% | 35.6% |
| ml-dsa-44 | m4fstack | 47.5% | 46.3% | 31.0% |
| ml-dsa-65 | clean | 52.2% | 17.6% | 27.3% |
| ml-dsa-65 | m4f | 47.0% | 19.9% | 46.3% |
| ml-dsa-65 | m4fstack | 53.5% | 29.4% | 37.2% |
# Size Evaluation
## Key Encapsulation Schemes
| Scheme | Implementation | .text [bytes] | .data [bytes] | .bss [bytes] | Total [bytes] |
| ------ | -------------- | ------------- | ------------- | ------------ | ------------- |
| ml-kem-512 | clean | 5,116 | 0 | 0 | 5,116 |
| ml-kem-512 | m4fspeed | 15,848 | 0 | 0 | 15,848 |
| ml-kem-512 | m4fstack | 13,328 | 0 | 0 | 13,328 |
| ml-kem-768 | clean | 5,120 | 0 | 0 | 5,120 |
| ml-kem-768 | m4fspeed | 16,016 | 0 | 0 | 16,016 |
| ml-kem-768 | m4fstack | 13,320 | 0 | 0 | 13,320 |
## Signature Schemes
| Scheme | Implementation | .text [bytes] | .data [bytes] | .bss [bytes] | Total [bytes] |
| ------ | -------------- | ------------- | ------------- | ------------ | ------------- |
| ml-dsa-44 | clean | 8,452 | 0 | 0 | 8,452 |
| ml-dsa-44 | m4f | 19,592 | 0 | 0 | 19,592 |
| ml-dsa-44 | m4fstack | 24,348 | 0 | 0 | 24,348 |
| ml-dsa-65 | clean | 7,964 | 0 | 0 | 7,964 |
| ml-dsa-65 | m4f | 19,100 | 0 | 0 | 19,100 |
| ml-dsa-65 | m4fstack | 23,620 | 0 | 0 | 23,620 |
