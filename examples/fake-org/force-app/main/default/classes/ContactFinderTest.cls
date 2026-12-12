@IsTest
private class ContactFinderTest {
    @IsTest static void finds() { ContactFinder.byEmail('a@b.test'); }
}
