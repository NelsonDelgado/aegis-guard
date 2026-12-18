/* Benign dummy shared object used to validate LKM untrusted-path VMA detection. */

int aegis_dummy_ping(void) {
    return 7;
}
