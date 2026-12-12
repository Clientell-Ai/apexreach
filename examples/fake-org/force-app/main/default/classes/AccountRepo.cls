public class AccountRepo {
    public static List<Account> load(List<Id> ids) {
        return [SELECT Id, Name FROM Account WHERE Id IN :ids];
    }
}
