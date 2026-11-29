export default class CleanBase {
    cleanup() {
        try {
            throw new Error("contained");
        } catch (error) {
            console.error(error);
        }
    }
}
