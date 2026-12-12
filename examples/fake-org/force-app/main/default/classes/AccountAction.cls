public inherited sharing class AccountAction {
    @InvocableMethod(label='Rename account')
    public static void run(List<Id> accountIds) {
        AccountService.rename(accountIds);
    }
}
