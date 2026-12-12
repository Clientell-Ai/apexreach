public inherited sharing class AccountService {
    public static void rename(List<Id> ids) {
        List<Account> rows = AccountRepo.load(ids);
        for (Account a : rows) { a.Name = a.Name + ' (checked)'; }
        update rows;
    }
}
