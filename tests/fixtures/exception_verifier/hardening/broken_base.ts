export class BrokenBase {
    cleanup() {
        throw new Error("cleanup failed");
    }
}
